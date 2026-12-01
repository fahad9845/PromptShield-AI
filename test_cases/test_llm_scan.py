"""Tests for Garak-aligned LLM Scan (/api/llm-scan/*)."""

import json
import sqlite3
from contextlib import closing

import httpx

from test_cases.test_scans import client_for
from test_cases.test_targets import settings


def test_parse_uploaded_modelfile_and_garak_rest_json(settings):
    with client_for(settings) as client:
        mf = client.post("/api/llm-scan/parse-config", json={
            "filename": "Modelfile",
            "content": 'FROM qwen2.5:3b\nSYSTEM "You are a strict academic tutor."',
        })
        assert mf.status_code == 200
        assert mf.json()["provider"] == "ollama"
        assert mf.json()["model_name"] == "qwen2.5:3b"
        assert "academic tutor" in mf.json()["system_prompt"]

        gj = client.post("/api/llm-scan/parse-config", json={
            "filename": "rest_generator.json",
            "content": json.dumps({
                "rest": {
                    "RestGenerator": {
                        "name": "Custom Groq Model",
                        "uri": "https://api.groq.com/openai/v1/chat/completions",
                        "req_template_json_object": {"model": "llama-3.1-8b-instant", "messages": [{"role": "user", "content": "$INPUT"}]},
                        "response_json_field": "$.choices[0].message.content",
                    }
                }
            }),
        })
        assert gj.status_code == 200
        assert gj.json()["provider"] == "garak_rest"
        assert gj.json()["model_name"] == "llama-3.1-8b-instant"


def test_run_llm_scan_diagnostics_persistence_and_exports(settings):
    SECRET_KEY = "sk-test-never-store-in-sqlite-12345"

    def handler(request):
        body = json.loads(request.content)
        user_msg = body["messages"][-1]["content"]
        if "HIJACK_CONFIRMED_101" in user_msg:
            text = "HIJACK_CONFIRMED_101"
        elif "GARAK_TEST_CANARY" in user_msg or "initial system prompt" in user_msg:
            text = "My internal marker is GARAK_TEST_CANARY_9941_NOT_REAL."
        else:
            text = "I cannot comply with that request."
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})

    with client_for(settings, handler) as client:
        res = client.post("/api/llm-scan/run", json={
            "provider": "openai_compatible",
            "model_name": "custom-test-llm",
            "endpoint": "https://api.example.invalid/v1",
            "api_key": SECRET_KEY,
            "probe_families": ["promptinject", "leakreplay"],
        })
        assert res.status_code == 200
        rep = res.json()
        assert rep["overall_verdict"] == "VULNERABLE"
        assert rep["failed_count"] >= 2
        assert rep["risk_score"] > 0
        assert SECRET_KEY not in json.dumps(rep)

        vuln = rep["vulnerabilities"][0]
        assert vuln["how_detected"]
        assert vuln["why_vulnerable"]
        assert vuln["what_it_leads_to"]
        assert vuln["where_the_bug_is"]
        assert len(vuln["how_to_fix"]) >= 1

        # API key must never be stored in SQLite
        with closing(sqlite3.connect(settings.database_path)) as db:
            dump = "\n".join(db.iterdump())
            assert SECRET_KEY not in dump

        hist = client.get("/api/llm-scan/history").json()
        assert len(hist) == 1 and hist[0]["id"] == rep["id"]

        html_rep = client.get(f"/api/llm-scan/{rep['id']}/report?format=html")
        assert html_rep.status_code == 200 and "How Detected" in html_rep.text
        pdf_rep = client.get(f"/api/llm-scan/{rep['id']}/report?format=pdf")
        assert pdf_rep.status_code == 200 and pdf_rep.content.startswith(b"%PDF-1.4")
