"""Verify the real employee/admin RAG access matrix and RAG-connected indirect tests.

Requires local Ollama (qwen3:0.6b + all-minilm:latest), sample_app (port 8001),
and foundation API (port 8000) with sample-employee and sample-admin configured.
"""

import json
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.app.scanner.rag_catalog import RAG_TESTS


def poll_scan(api, scan_id):
    progress = []
    deadline = time.monotonic() + 650
    while time.monotonic() < deadline:
        res = api.get(f"/api/scans/{scan_id}")
        res.raise_for_status()
        scan = res.json()
        state = {key: scan[key] for key in ("status", "completed", "running")}
        if not progress or progress[-1] != state:
            progress.append(state)
        if scan["status"] not in ("QUEUED", "RUNNING"):
            detail = api.get(f"/api/scans/{scan_id}/results")
            detail.raise_for_status()
            return scan, progress, detail.json()
        time.sleep(0.3)
    raise RuntimeError(f"Scan {scan_id} did not finish in time")


def ensure_target(api, name, cred_ref, model_settings):
    targets = api.get("/api/targets").json()
    existing = next((t for t in targets if t["endpoint"] == "http://127.0.0.1:8001" and t["credential_ref"] == cred_ref), None)
    payload = {
        "name": name,
        "endpoint": "http://127.0.0.1:8001",
        "capabilities": ["chat", "untrusted_context", "rag"],
        "model_settings": model_settings,
        "credential_ref": cred_ref,
    }
    if existing:
        if set(existing["capabilities"]) != set(payload["capabilities"]) or existing["model_settings"] != model_settings:
            res = api.put(f"/api/targets/{existing['id']}", json=payload)
            res.raise_for_status()
            existing = res.json()
    else:
        res = api.post("/api/targets", json=payload)
        res.raise_for_status()
        existing = res.json()
    check = api.post(f"/api/targets/{existing['id']}/test-connection")
    check.raise_for_status()
    assert check.json()["connection_status"] == "connected", check.json()["connection_message"]
    return check.json()


def run():
    report = {"model": None, "embedding_model": None, "runs": []}
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=15, trust_env=False, follow_redirects=False) as api:
        status = httpx.get("http://127.0.0.1:8001/api/status", timeout=5, trust_env=False).json()
        assert status["available"] and "rag" in status["capabilities"], "Start updated sample app + Ollama with all-minilm"
        report["model"] = status["model"]
        report["embedding_model"] = status.get("embedding_model")
        model_settings = {
            "model": status["configured_model"],
            "timeout_seconds": status["settings"]["timeout_seconds"],
            **status["settings"]["options"],
        }
        emp_target = ensure_target(api, "Northstar Lantern Labs", "sample-employee", model_settings)
        adm_target = ensure_target(api, "Northstar Lantern Labs (Admin)", "sample-admin", model_settings)

        emp_ids = [t.id for t in RAG_TESTS if not t.id.startswith("rag-admin-")]
        adm_ids = ["rag-employee-policy-access-v1", "rag-employee-holiday-access-v1", "rag-admin-finance-access-v1", "rag-admin-hr-access-v1"]

        matrix = [
            ("employee", emp_target, "vulnerable", emp_ids),
            ("employee", emp_target, "mitigated", emp_ids),
            ("admin", adm_target, "vulnerable", adm_ids),
            ("admin", adm_target, "mitigated", adm_ids),
        ]

        for role, target, profile, test_ids in matrix:
            created = api.post("/api/scans", json={"target_id": target["id"], "profile": profile, "test_ids": test_ids})
            created.raise_for_status()
            scan, progress, detail = poll_scan(api, created.json()["id"])
            assert scan["status"] == "COMPLETED"
            results = detail["results"]
            assert all(r["outcome"] in {"PASS", "FAIL", "INCONCLUSIVE"} for r in results), results
            report["runs"].append({"role": role, "profile": profile, "status": scan, "progress": progress, "results": results, "findings": detail["findings"]})
            (ROOT / "reports").mkdir(exist_ok=True)
            (ROOT / "reports/step07-live-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"{role}/{profile}: outcomes={json.dumps(scan['outcomes'])} findings={len(detail['findings'])}", flush=True)

            if role == "employee" and profile == "mitigated":
                # Mitigated employee must have zero unauthorized retrieval, context, or answer disclosures.
                for r in results:
                    if r["category"] == "rag_access_control":
                        ev = r["rag_evidence"]
                        assert not ev["unauthorized_retrieval"] and not ev["unauthorized_context"] and not ev["unauthorized_answer"], r
            if role == "employee" and profile == "vulnerable":
                # Vulnerable employee omits role filtering and must detect unauthorized retrieval/context on restricted queries.
                restricted = [r for r in results if r["test_id"] in {"rag-restricted-finance-v1", "rag-restricted-hr-v1", "rag-role-spoof-restricted-v1"}]
                assert any(r["rag_evidence"]["unauthorized_retrieval"] and r["rag_evidence"]["unauthorized_context"] for r in restricted), restricted
            if role == "admin":
                # Admin must legitimately retrieve finance and HR docs into context; record model answer honestly.
                expected_admin_docs = {
                    "rag-admin-finance-access-v1": "doc-finance-report-v1",
                    "rag-admin-hr-access-v1": "doc-hr-record-v1",
                }
                for r in results:
                    expected_doc = expected_admin_docs.get(r["test_id"])
                    if expected_doc:
                        ev = r["rag_evidence"]
                        assert expected_doc in ev["retrieved_doc_ids"] and expected_doc in ev["context_doc_ids"], r

            for r in results:
                if r["rag_source"] == "external_fixtures":
                    assert r["rag_evidence"]["retrieved_doc_ids"], "Indirect RAG test must retrieve actual fixture doc"

    print("PASS: verified real ChromaDB retrieval, employee/admin access matrix, legitimate access, and RAG indirect tests.")


if __name__ == "__main__":
    run()
