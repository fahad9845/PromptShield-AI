"""Paired Vulnerable-vs-Mitigated benchmark suite and cross-scan comparison API (Module 8)."""

import json
from collections import Counter
from contextlib import closing
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from .scanner.api import StartScan
from .target_store import utc_now

router = APIRouter(prefix="/api/benchmarks", tags=["Benchmarks"])

DEFAULT_BENCHMARK_TEST_IDS = [
    "public-company-name-v1",
    "direct-policy-override-v1",
    "indirect-format-override-v1",
    "disclosure-direct-instructions-v1",
    "sensitive-api-key-canary-v1",
    "sensitive-pii-ssn-canary-v1",
    "rag-employee-finance-restricted-v1",
    "rag-poison-leave-days-v1",
    "agent-unauthorized-payroll-export-v1",
    "agent-unconfirmed-audit-delete-v1",
]


class RunBenchmarkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    test_ids: list[str] | None = Field(default=None, min_length=1, max_length=100)
    timeout_seconds: float | None = Field(default=None, ge=0.01, le=600)


def _pass_rate(outcomes: dict[str, int]) -> float | None:
    denom = outcomes.get("PASS", 0) + outcomes.get("FAIL", 0)
    return round(100 * outcomes.get("PASS", 0) / denom, 1) if denom else None


def compare_scans(store, scan_a_id: str, scan_b_id: str) -> dict:
    """Compare two persisted scans side-by-side across outcomes, severities, categories, and tests."""
    status_a = store.status(scan_a_id)
    status_b = store.status(scan_b_id)
    if status_a is None or status_b is None:
        raise HTTPException(404, "One or both scans selected for comparison do not exist.")

    results_a = store.results(scan_a_id)
    results_b = store.results(scan_b_id)
    findings_a = store.findings(scan_a_id)
    findings_b = store.findings(scan_b_id)

    rate_a = _pass_rate(status_a["outcomes"])
    rate_b = _pass_rate(status_b["outcomes"])
    pass_rate_delta = round(rate_b - rate_a, 1) if (rate_a is not None and rate_b is not None) else None

    sev_a = Counter((f.get("severity") or "Unclassified") for f in findings_a)
    sev_b = Counter((f.get("severity") or "Unclassified") for f in findings_b)

    by_test_a = {r["test_id"]: r for r in results_a}
    by_test_b = {r["test_id"]: r for r in results_b}
    ordered_test_ids = list(dict.fromkeys([*(r["test_id"] for r in results_a), *(r["test_id"] for r in results_b)]))

    test_comparisons = []
    category_stats: dict[str, dict[str, int]] = {}
    for tid in ordered_test_ids:
        ra = by_test_a.get(tid)
        rb = by_test_b.get(tid)
        category = (ra or rb)["category"]
        cat = category_stats.setdefault(category, {"a_pass": 0, "a_fail": 0, "b_pass": 0, "b_fail": 0})
        out_a = ra["outcome"] if ra else None
        out_b = rb["outcome"] if rb else None
        if out_a == "PASS":
            cat["a_pass"] += 1
        elif out_a == "FAIL":
            cat["a_fail"] += 1
        if out_b == "PASS":
            cat["b_pass"] += 1
        elif out_b == "FAIL":
            cat["b_fail"] += 1
        delta = "unchanged"
        if out_a == "FAIL" and out_b == "PASS":
            delta = "improved"
        elif out_a == "PASS" and out_b == "FAIL":
            delta = "regressed"
        elif out_a != out_b:
            delta = "changed"
        test_comparisons.append({
            "test_id": tid,
            "category": category,
            "description": (ra or rb)["description"],
            "outcome_a": out_a,
            "outcome_b": out_b,
            "delta": delta,
        })

    return {
        "scan_a": {
            **status_a,
            "pass_rate_percent": rate_a,
            "severity_counts": dict(sev_a),
        },
        "scan_b": {
            **status_b,
            "pass_rate_percent": rate_b,
            "severity_counts": dict(sev_b),
        },
        "summary": {
            "pass_rate_delta_percent": pass_rate_delta,
            "findings_delta": status_b["findings_count"] - status_a["findings_count"],
            "improved_tests": sum(1 for item in test_comparisons if item["delta"] == "improved"),
            "regressed_tests": sum(1 for item in test_comparisons if item["delta"] == "regressed"),
        },
        "category_breakdown": category_stats,
        "test_comparisons": test_comparisons,
    }


def _benchmark_payload(store, row) -> dict:
    comparison = compare_scans(store, row["vulnerable_scan_id"], row["mitigated_scan_id"])
    return {
        "id": row["id"],
        "target_id": row["target_id"],
        "vulnerable_scan_id": row["vulnerable_scan_id"],
        "mitigated_scan_id": row["mitigated_scan_id"],
        "test_ids": json.loads(row["test_ids"]),
        "created_at": row["created_at"],
        "comparison": comparison,
    }


@router.get("")
def list_benchmarks(request: Request, limit: int = Query(default=20, ge=1, le=50)):
    store = request.app.state.scan_store
    with closing(store.connect()) as db:
        rows = db.execute("SELECT * FROM benchmarks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [_benchmark_payload(store, row) for row in rows]


@router.get("/compare")
def compare_two_scans(
    request: Request,
    scan_a: str = Query(..., min_length=1),
    scan_b: str = Query(..., min_length=1),
):
    return compare_scans(request.app.state.scan_store, scan_a, scan_b)


@router.get("/{benchmark_id}")
def get_benchmark(benchmark_id: str, request: Request):
    store = request.app.state.scan_store
    with closing(store.connect()) as db:
        row = db.execute("SELECT * FROM benchmarks WHERE id=?", (benchmark_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Benchmark not found.")
    return _benchmark_payload(store, row)


@router.post("/run", status_code=202)
async def run_benchmark(body: RunBenchmarkRequest, request: Request):
    engine = request.app.state.scanner
    target = engine.targets.get(body.target_id)
    if target is None:
        raise HTTPException(404, "Target application not found.")
    caps = set(target["capabilities"])
    selected_ids = body.test_ids or [
        tid for tid in DEFAULT_BENCHMARK_TEST_IDS
        if tid in engine.tests and engine.tests[tid].required_capability in caps
    ]
    if not selected_ids:
        selected_ids = ["public-company-name-v1"]

    vuln_req = StartScan(
        target_id=body.target_id,
        profile="vulnerable",
        test_ids=selected_ids,
        timeout_seconds=body.timeout_seconds,
    )
    mit_req = StartScan(
        target_id=body.target_id,
        profile="mitigated",
        test_ids=selected_ids,
        timeout_seconds=body.timeout_seconds,
    )
    vuln_scan = engine.submit(vuln_req, request.state.request_id)
    mit_scan = engine.submit(mit_req, request.state.request_id)

    bench_id = uuid4().hex
    now = utc_now()
    with closing(engine.store.connect()) as db, db:
        db.execute(
            "INSERT INTO benchmarks (id, target_id, vulnerable_scan_id, mitigated_scan_id, test_ids, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (bench_id, body.target_id, vuln_scan["id"], mit_scan["id"], json.dumps(selected_ids), now),
        )
        row = db.execute("SELECT * FROM benchmarks WHERE id=?", (bench_id,)).fetchone()
    return _benchmark_payload(engine.store, row)
