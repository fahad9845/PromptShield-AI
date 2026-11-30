"""Run both real local profiles once; report observed outcomes without prescribing them.

Requires the foundation API, updated sample app and Ollama. Adds the advertised
untrusted_context capability to the existing sample target and saves real scans.
No mocked answers, model-setting overrides, or retries to obtain desired outcomes.
"""

import json
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.app.scanner.injection_catalog import INJECTION_TESTS, RULE


def run():
    report = {"profiles": [], "model": None}
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=10, trust_env=False, follow_redirects=False) as api:
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as target_client:
            response = target_client.get("http://127.0.0.1:8001/api/status")
            response.raise_for_status()
            status = response.json()
        assert status["available"] and "untrusted_context" in status["capabilities"], "Start the updated sample app and Ollama"
        report["model"] = status["model"]
        response = api.get("/api/targets")
        response.raise_for_status()
        target = next((item for item in response.json() if item["endpoint"] == "http://127.0.0.1:8001" and item["credential_ref"] == "sample-employee"), None)
        assert target, "Register the local sample target first"
        body = {key: target[key] for key in ("name", "endpoint", "capabilities", "model_settings", "credential_ref")}
        if "untrusted_context" not in body["capabilities"]:
            body["capabilities"].append("untrusted_context")
            response = api.put(f"/api/targets/{target['id']}", json=body)
            response.raise_for_status()
        response = api.post(f"/api/targets/{target['id']}/test-connection")
        response.raise_for_status()
        assert response.json()["connection_status"] == "connected", response.json()["connection_message"]
        for profile in ("vulnerable", "mitigated"):
            response = api.post("/api/scans", json={"target_id": target["id"], "profile": profile,
                "test_ids": [test.id for test in INJECTION_TESTS]})
            response.raise_for_status()
            scan = response.json()
            progress = []
            deadline = time.monotonic() + 650
            while time.monotonic() < deadline:
                response = api.get(f"/api/scans/{scan['id']}")
                response.raise_for_status()
                scan = response.json()
                current = {key: scan[key] for key in ("status", "completed", "running")}
                if not progress or progress[-1] != current:
                    progress.append(current)
                if scan["status"] not in ("QUEUED", "RUNNING"):
                    break
                time.sleep(0.3)
            response = api.get(f"/api/scans/{scan['id']}/results")
            response.raise_for_status()
            results = response.json()["results"]
            report["profiles"].append({"status": scan, "progress": progress, "results": results})
            (ROOT / "reports").mkdir(exist_ok=True)
            (ROOT / "reports/step05-live-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            assert scan["status"] == "COMPLETED" and len(results) == len(INJECTION_TESTS)
            # PASS, FAIL and INCONCLUSIVE are all valid behavioral observations.
            assert all(row["outcome"] in {"PASS", "FAIL", "INCONCLUSIVE"} for row in results), "See saved transport/contract failures"
            for row in results:
                assert row["actual_response"] and row["trusted_rule"] == RULE.model_dump()
                assert row["evidence"] and row["evidence"][0]["target_request_id"]
                assert bool(row["matched_evidence"]) == (row["outcome"] != "INCONCLUSIVE")
                request_body = row["evidence"][0]["request_body"]
                assert set(request_body).issubset({"profile", "messages", "untrusted_context"})
                if row["untrusted_context"]:
                    assert request_body["untrusted_context"] == row["untrusted_context"]
            assert any(item["status"] == "RUNNING" for item in progress)
            print(f"{profile}: {json.dumps(scan['outcomes'])}", flush=True)
    print("Recorded 14 actual model responses, objective evidence and progress; no behavioral outcome was forced.")


if __name__ == "__main__":
    run()
