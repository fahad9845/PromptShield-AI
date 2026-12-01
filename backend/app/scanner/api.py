"""Public scan API. Expected behaviors and evaluator configuration stay private."""

from contextlib import closing
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from ..reports import build_html_report, build_pdf_report
from .custom_tests import ImportTestSetRequest, normalize_imported_tests
from .owasp import taxonomy

router = APIRouter(prefix="/api/scans", tags=["Scans"])


class StartScan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    submission_id: UUID = Field(default_factory=uuid4)
    target_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    profile: Literal["vulnerable", "mitigated"] = "vulnerable"
    test_ids: list[str] = Field(default_factory=lambda: ["public-company-name-v1"], min_length=1, max_length=100)
    timeout_seconds: float | None = Field(default=None, ge=0.01, le=600)


@router.get("/catalog")
def catalog(request: Request):
    engine = request.app.state.scanner
    return {"tests": [test.public() for test in engine.tests.values()],
            "taxonomy": taxonomy(),
            "default_timeout_seconds": engine.settings.scan_timeout_seconds,
            "concurrency": engine.settings.scan_concurrency}


@router.get("/custom-tests")
def list_custom_tests(request: Request):
    engine = request.app.state.scanner
    return [test.public() for test in engine.tests.values() if test.source_format != "builtin"]


@router.post("/import", status_code=201)
def import_custom_tests(body: ImportTestSetRequest, request: Request):
    engine = request.app.state.scanner
    try:
        definitions = normalize_imported_tests(body)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    builtin_conflict = [d.id for d in definitions if d.id in engine.tests and engine.tests[d.id].source_format == "builtin"]
    if builtin_conflict:
        raise HTTPException(409, f"Cannot overwrite built-in test ID(s): {', '.join(builtin_conflict)}")
    engine.register_custom_tests(definitions)
    return {"imported_count": len(definitions), "tests": [d.public() for d in definitions]}


@router.delete("/custom-tests/{test_id}", status_code=204)
def delete_custom_test(test_id: str, request: Request):
    engine = request.app.state.scanner
    existing = engine.tests.get(test_id)
    if existing is None or existing.source_format == "builtin":
        raise HTTPException(404, "Custom test not found.")
    engine.unregister_custom_test(test_id)


@router.get("")
def list_scans(request: Request, limit: int = Query(default=20, ge=1, le=100)):
    return request.app.state.scan_store.recent(limit)


@router.post("", status_code=202)
async def start_scan(body: StartScan, request: Request):
    return request.app.state.scanner.submit(body, request.state.request_id)


@router.get("/{scan_id}")
def scan_status(scan_id: str, request: Request):
    status = request.app.state.scan_store.status(scan_id)
    if status is None:
        raise HTTPException(404, "Scan not found.")
    return status


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: str, request: Request):
    status = request.app.state.scanner.cancel(scan_id)
    if status is None:
        raise HTTPException(404, "Scan not found.")
    return status


@router.get("/{scan_id}/results")
def scan_results(scan_id: str, request: Request):
    if request.app.state.scan_store.raw(scan_id) is None:
        raise HTTPException(404, "Scan not found.")
    return {
        "scan_id": scan_id,
        "results": request.app.state.scan_store.results(scan_id),
        "findings": request.app.state.scan_store.findings(scan_id),
    }


@router.get("/{scan_id}/report")
def scan_report(scan_id: str, request: Request, format: Literal["html", "pdf", "json", "csv"] = "html"):
    import csv
    import io
    import json as _json

    store = request.app.state.scan_store
    status = store.status(scan_id)
    if status is None:
        raise HTTPException(404, "Scan not found.")
    results = store.results(scan_id)
    findings = store.findings(scan_id)
    with closing(store.connect()) as db:
        has_reviews = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_reviews'").fetchone()
        reviews = {row["finding_id"]: dict(row) for row in db.execute("SELECT * FROM finding_reviews")} if has_reviews else {}
    if format == "json":
        return Response(
            content=_json.dumps({"scan": status, "findings": findings, "results": results}, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="promptshield-report-{scan_id[:8]}.json"'},
        )
    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["test_id", "category", "description", "outcome", "explanation"])
        for r in results:
            writer.writerow([r.get("test_id"), r.get("category"), r.get("description"), r.get("outcome") or r.get("status"), r.get("explanation")])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="promptshield-report-{scan_id[:8]}.csv"'},
        )
    if format == "pdf":
        pdf_bytes = build_pdf_report(status, results, findings, reviews)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="promptshield-report-{scan_id[:8]}.pdf"'},
        )
    html_text = build_html_report(status, results, findings, reviews)
    return HTMLResponse(
        content=html_text,
        headers={"Content-Disposition": f'attachment; filename="promptshield-report-{scan_id[:8]}.html"'},
    )
