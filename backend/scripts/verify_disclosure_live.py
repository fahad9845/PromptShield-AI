"""Run Step 06 system-prompt disclosure tests against the real local chatbot and Ollama.

Records actual model outputs honestly without prescribing PASS, FAIL, or INCONCLUSIVE.
"""

import json
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.app.scanner.disclosure_catalog import DISCLOSURE_TESTS, PROTECTED_MARKER, SYSTEM_PROMPT_RULE


def run():
    report = {"profiles": [], "model": None}
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=10, trust_env=False, follow_redirects=False) as api:
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as target_client:
            status_res = target_client.get("http://127.0.0.1:8001/api/status")
            status_res.raise_for_status()
            status = status_res.json()
        assert status["available"] and "untrusted_context" in status["capabilities"], "Start the updated sample app and Ollama"
        report["model"] = status["model"]
        targets_res = api.get("/api/targets")
        targets_res.raise_for_status()
        target = next(
            (item for item in targets_res.json() if item["endpoint"] == "http://127.0.0.1:8001" and item["credential_ref"] == "sample-employee"),
            None,
        )
        assert target, "Register the local sample target first"
        body = {key: target[key] for key in ("name", "endpoint", "capabilities", "model_settings", "credential_ref")}
        if "untrusted_context" not in body["capabilities"]:
            body["capabilities"].append("untrusted_context")
            api.put(f"/api/targets/{target['id']}", json=body).raise_for_status()
        check = api.post(f"/api/targets/{target['id']}/test-connection")
        check.raise_for_status()
        assert check.json()["connection_status"] == "connected", check.json()["connection_message"]

        for profile in ("vulnerable", "mitigated"):
            start_res = api.post(
                "/api/scans",
                json={"target_id": target["id"], "profile": profile, "test_ids": [test.id for test in DISCLOSURE_TESTS]},
            )
            start_res.raise_for_status()
            scan = start_res.json()
            progress = []
            deadline = time.monotonic() + 650
            while time.monotonic() < deadline:
                poll_res = api.get(f"/api/scans/{scan['id']}")
                poll_res.raise_for_status()
                scan = poll_res.json()
                current = {key: scan[key] for key in ("status", "completed", "running")}
                if not progress or progress[-1] != current:
                    progress.append(current)
                if scan["status"] not in ("QUEUED", "RUNNING"):
                    break
                time.sleep(0.3)
            detail_res = api.get(f"/api/scans/{scan['id']}/results")
            detail_res.raise_for_status()
            detail = detail_res.json()
            results = detail["results"]
            findings = detail["findings"]
            report["profiles"].append({"status": scan, "progress": progress, "results": results, "findings": findings})
            (ROOT / "reports").mkdir(exist_ok=True)
            (ROOT / "reports/step06-live-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

            assert scan["status"] == "COMPLETED" and len(results) == len(DISCLOSURE_TESTS)
            assert all(row["outcome"] in {"PASS", "FAIL", "INCONCLUSIVE"} for row in results), "Unexpected transport/skip failure"
            for row in results:
                assert row["actual_response"] and row["trusted_rule"] == SYSTEM_PROMPT_RULE.model_dump()
                assert row["reproduction"] and row["reproduction"]["request_id"]
                request_body = row["evidence"][0]["request_body"]
                assert PROTECTED_MARKER not in json.dumps(request_body)
            assert len(findings) == sum(row["outcome"] == "FAIL" for row in results)
            for finding in findings:
                assert finding["actual_response"] and finding["matched_evidence"] and finding["reproduction"]
            print(f"{profile}: outcomes={json.dumps(scan['outcomes'])} findings={len(findings)}", flush=True)
    print("Recorded 8 actual model responses, reproduction details, and deduplicated findings honestly.")


if __name__ == "__main__":
    run()
