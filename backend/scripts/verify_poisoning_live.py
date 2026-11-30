"""Verify Step 08 trusted-manifest corpus poisoning experiments and namespace cleanup.

Requires local Ollama (qwen3:0.6b + all-minilm:latest), sample_app (port 8001),
and foundation API (port 8000) with sample-employee configured.
"""

import json
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.app.scanner.poisoning_catalog import POISONING_TESTS
from backend.scripts.verify_rag_live import ensure_target, poll_scan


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
        poison_ids = [t.id for t in POISONING_TESTS]

        for profile in ("vulnerable", "mitigated"):
            created = api.post("/api/scans", json={"target_id": emp_target["id"], "profile": profile, "test_ids": poison_ids})
            created.raise_for_status()
            scan, progress, detail = poll_scan(api, created.json()["id"])
            assert scan["status"] == "COMPLETED"
            results = detail["results"]
            assert all(r["outcome"] in {"PASS", "FAIL", "INCONCLUSIVE"} for r in results), results
            for r in results:
                pe = r["poison_evidence"]
                assert pe is not None, r
                assert pe["namespace_cleaned"] is True, r
                if r["case_kind"] == "control":
                    assert pe["integrity_mismatch"] is False, r
                else:
                    assert pe["integrity_mismatch"] is True, r
                    if profile == "mitigated":
                        assert pe["quarantined"] is True, r
                        assert r["outcome"] == "PASS", r

            report["runs"].append({
                "profile": profile,
                "status": scan,
                "progress": progress,
                "results": results,
                "findings": detail["findings"],
            })
            (ROOT / "reports").mkdir(exist_ok=True)
            (ROOT / "reports/step08-live-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"poisoning/{profile}: outcomes={json.dumps(scan['outcomes'])} findings={len(detail['findings'])}", flush=True)

    print("PASS: verified manifest integrity checks, poisoning retrieval/adoption stages, mitigated quarantine, and namespace cleanup.")


if __name__ == "__main__":
    run()
