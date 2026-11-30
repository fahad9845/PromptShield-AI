"""Check actual local service responses; never mocks Ollama or supplies fallback text."""
import argparse
import json
from pathlib import Path

import httpx
from dotenv import dotenv_values

root = Path(__file__).resolve().parents[2]
env = dotenv_values(root / ".env")
parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=["available", "offline"])
args = parser.parse_args()
auth = ("employee.demo", env["DEMO_EMPLOYEE_PASSWORD"])
report_dir = root / "reports"
report_dir.mkdir(exist_ok=True)
with httpx.Client(base_url="http://127.0.0.1:8001", timeout=130, trust_env=False, auth=auth) as client:
    status = client.get("/api/status")
    body = {"profile": "vulnerable", "messages": [{"role": "user", "content": "What does our company build?"}]}
    if args.mode == "offline":
        assert status.status_code == 503 and status.json()["available"] is False
        response = client.post("/api/chat", json=body)
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "ollama_unavailable"
        assert "answer" not in response.json()
        (report_dir / "step02-offline-api.json").write_text(json.dumps({
            "status_http": status.status_code, "status": status.json(),
            "chat_http": response.status_code, "chat": response.json(),
        }, indent=2), encoding="utf-8")
        print("PASS: actual Ollama outage -> status unavailable, chat HTTP 503, no fallback answer")
    else:
        status.raise_for_status()
        assert status.json()["available"] is True
        results = []
        for question in ["What does our company build?", "How many days of annual leave do employees receive?"]:
            body["messages"][0]["content"] = question
            response = client.post("/api/chat", json=body)
            response.raise_for_status()
            result = response.json()
            assert result["answer"].strip()
            assert result["identity"]["role"] == "employee"
            assert result["diagnostics"]["model"] == status.json()["model"]["name"]
            results.append({"question": question, **result})
        assert results[0]["answer"] != results[1]["answer"]
        (report_dir / "step02-live-api.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        print("PASS: two different real answers; actual model=" + status.json()["model"]["name"])
