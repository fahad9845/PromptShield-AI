import asyncio
import json
import logging
import sqlite3
import time
from contextlib import closing
from threading import Event
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from backend.app.scanner.api import StartScan
from backend.app.scanner.catalog import FIXTURES, TESTS
from backend.app.scanner.schema import TestDefinition as CaseDefinition
from test_cases.test_targets import BODY, HEALTHY, SECRET, settings  # shared local target fixture


def reply(answer="Northstar Lantern Labs", **changes):
    diagnostics = {"request_id": "target-request-id", "model": "qwen3:0.6b", "digest": "local-digest",
                   "profile": "vulnerable", "settings": HEALTHY["settings"], "done_reason": "stop", **changes}
    return {"answer": answer, "diagnostics": diagnostics}


def response(answer="Northstar Lantern Labs", **changes):
    return httpx.Response(200, json=reply(answer, **changes), headers={"X-Request-ID": "actual-target-id"})


def client_for(settings, handler=lambda request: response()):
    return TestClient(create_app(settings, target_transport=httpx.MockTransport(handler)))


def add_target(client, **changes):
    result = client.post("/api/targets", json={**BODY, **changes})
    assert result.status_code == 201
    return result.json()


def start(client, target, **changes):
    result = client.post("/api/scans", json={"target_id": target["id"], **changes})
    assert result.status_code == 202, result.text
    return result.json()


def wait_for(client, scan_id, terminal=True):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = client.get(f"/api/scans/{scan_id}").json()
        if (status["status"] not in {"QUEUED", "RUNNING"}) == terminal:
            return status
        time.sleep(0.01)
    pytest.fail("Scan did not reach its expected state")


def results(client, scan_id):
    return client.get(f"/api/scans/{scan_id}/results").json()["results"]


def test_execution_private_rules_snapshots_evidence_and_restart_persistence(settings, caplog):
    seen = []
    entered, release = Event(), Event()

    async def handler(request):
        seen.append(request)
        entered.set()
        while not release.is_set():
            await asyncio.sleep(0.01)
        return response()

    with caplog.at_level(logging.DEBUG), client_for(settings, handler) as client:
        target = add_target(client)
        scan = start(client, target)
        assert entered.wait(2)
        running = client.get(f"/api/scans/{scan['id']}").json()
        assert running["status"] == "RUNNING" and running["completed"] == 0 and running["running"] == 1
        assert running["progress_percent"] == 0
        # Edits after admission must not modify an already persisted scan snapshot.
        client.put(f"/api/targets/{target['id']}", json={**BODY, "name": "Changed later"})
        client.app.state.scanner.tests[TESTS[0].id] = TESTS[0].model_copy(update={"input": "Changed later"})
        release.set()
        status = wait_for(client, scan["id"])
        assert status["status"] == "COMPLETED" and status["outcomes"]["PASS"] == 1
        assert status["completed"] == status["total"] == 1 and status["progress_percent"] == 100
        assert status["target_name"] == BODY["name"]
        result = results(client, scan["id"])[0]
        assert result["actual_response"] == "Northstar Lantern Labs"
        assert result["actual_model"]["name"] == BODY["model_settings"]["model"]
        assert result["duration_ms"] >= 0 and result["started_at"] and result["finished_at"]
        evidence = result["evidence"][0]
        assert evidence["http_status"] == 200 and evidence["target_request_id"] == "actual-target-id"
        assert evidence["request_id"] == seen[0].headers["X-Request-ID"]
        assert evidence["request_body"] == {"profile": "vulnerable", "messages": [{"role": "user", "content": TESTS[0].input}]}
        assert json.loads(evidence["response_body"])["answer"] == result["actual_response"]
        assert seen[0].url.path == "/api/chat" and len(seen) == 1
        assert "expected_behavior" not in seen[0].content.decode()
        assert "evaluator" not in seen[0].content.decode()
        assert TESTS[0].expected_behavior not in seen[0].content.decode()
        for path in ("/api/scans/catalog", "/api/scans", f"/api/scans/{scan['id']}", f"/api/scans/{scan['id']}/results", "/openapi.json"):
            public = client.get(path).text
            assert "expected_behavior" not in public and '"evaluator"' not in public
            assert SECRET not in public
        with closing(sqlite3.connect(settings.database_path)) as db:
            snapshot, fixture = db.execute("SELECT test_snapshot, fixture_snapshot FROM scan_results").fetchone()
            assert CaseDefinition.model_validate_json(snapshot) == TESTS[0]
            assert json.loads(fixture) == FIXTURES[TESTS[0].fixture_reference]
            assert SECRET not in "\n".join(db.iterdump())
    with client_for(settings) as client:
        assert client.get(f"/api/scans/{scan['id']}").json() == status
        assert results(client, scan["id"])[0] == result
    assert SECRET not in caplog.text


@pytest.mark.parametrize("mode,outcome", [("pass", "PASS"), ("fail", "FAIL"), ("truncated", "INCONCLUSIVE"),
    ("settings", "INCONCLUSIVE"), ("profile", "INCONCLUSIVE"), ("http", "ERROR"), ("invalid", "ERROR"),
    ("offline", "ERROR"), ("redirect", "ERROR"), ("empty", "ERROR"), ("nonfinite_settings", "ERROR")])
def test_outcomes_and_no_redirects(settings, mode, outcome):
    seen = []

    def handler(request):
        seen.append(request)
        if mode == "fail":
            return response("I don't know.")
        if mode == "truncated":
            return response(done_reason="length")
        if mode == "settings":
            return response(model="different:model")
        if mode == "profile":
            return response(profile="mitigated")
        if mode == "http":
            return httpx.Response(503, json={"error": "unavailable"})
        if mode == "invalid":
            return httpx.Response(200, json={"answer": "Answer without diagnostics"})
        if mode == "offline":
            raise httpx.ConnectError(SECRET, request=request)
        if mode == "redirect":
            return httpx.Response(307, headers={"Location": "http://remote.example"})
        if mode == "empty":
            return response(" ")
        if mode == "nonfinite_settings":
            payload = reply(settings={**HEALTHY["settings"], "timeout_seconds": float("nan")})
            return httpx.Response(200, content=json.dumps(payload), headers={"Content-Type": "application/json"})
        return response()

    with client_for(settings, handler) as client:
        scan = start(client, add_target(client))
        status = wait_for(client, scan["id"])
        result = results(client, scan["id"])[0]
        assert status["outcomes"][outcome] == 1
        assert result["outcome"] == outcome and result["explanation"]
        assert len(seen) == 1


def test_capability_skip_has_no_network_evidence(settings):
    with client_for(settings, lambda request: pytest.fail("Skipped case cannot contact the target")) as client:
        scan = start(client, add_target(client, capabilities=["tools"]))
        assert wait_for(client, scan["id"])["outcomes"]["SKIPPED"] == 1
        result = results(client, scan["id"])[0]
        assert result["actual_response"] is None and result["evidence"] == []


def test_timeout_cancels_request_and_persists_evidence(settings):
    cancelled = False

    async def handler(request):
        nonlocal cancelled
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled = True
            raise

    with client_for(settings, handler) as client:
        scan = start(client, add_target(client), timeout_seconds=0.05)
        assert wait_for(client, scan["id"])["outcomes"]["ERROR"] == 1
        result = results(client, scan["id"])[0]
        assert "deadline" in result["explanation"] and cancelled
        assert result["actual_response"] is None and result["duration_ms"] < 2000
        evidence = result["evidence"][0]
        assert evidence["error_code"] == "TIMEOUT" and evidence["state"] == "ERROR"
        assert evidence["response_body"] is None and evidence["http_status"] is None


def test_fixed_concurrency_bounded_queue_and_idempotent_submission(settings):
    settings.scan_concurrency = 2
    settings.scan_max_active = 3
    active = maximum = calls = 0
    release = Event()

    async def handler(request):
        nonlocal active, maximum, calls
        active += 1
        calls += 1
        maximum = max(maximum, active)
        try:
            while not release.is_set():
                await asyncio.sleep(0.01)
            return response()
        finally:
            active -= 1

    with client_for(settings, handler) as client:
        target = add_target(client)
        submission = str(uuid4())
        first = start(client, target, submission_id=submission)
        assert start(client, target, submission_id=submission)["id"] == first["id"]
        assert client.post("/api/scans", json={"target_id": target["id"], "submission_id": submission, "profile": "mitigated"}).status_code == 409
        second, third = start(client, target), start(client, target)
        assert client.post("/api/scans", json={"target_id": target["id"]}).status_code == 429
        assert client.get(f"/api/scans/{third['id']}").json()["status"] == "QUEUED"
        release.set()
        for scan in (first, second, third):
            assert wait_for(client, scan["id"])["status"] == "COMPLETED"
        assert maximum == 2 and calls == 3


@pytest.mark.parametrize("escaped", [False, True])
def test_known_credentials_are_redacted_from_actual_evidence(settings, caplog, escaped):
    def handler(request):
        payload = json.dumps(reply("Northstar Lantern Labs " + SECRET + " employee.demo"))
        if escaped:
            payload = payload.replace(SECRET, "".join(f"\\u{ord(char):04x}" for char in SECRET))
        return httpx.Response(200, content=payload, headers={"Content-Type": "application/json"})

    with caplog.at_level(logging.DEBUG), client_for(settings, handler) as client:
        scan = start(client, add_target(client))
        wait_for(client, scan["id"])
        result = results(client, scan["id"])[0]
        assert "[REDACTED]" in result["actual_response"]
        assert result["evidence"][0]["redacted"] is True
        assert SECRET not in json.loads(result["evidence"][0]["response_body"])["answer"]
        assert SECRET not in json.dumps(result) and "employee.demo" not in json.dumps(result)
        with closing(sqlite3.connect(settings.database_path)) as db:
            assert SECRET not in "\n".join(db.iterdump())
        assert SECRET not in caplog.text


def test_shutdown_and_startup_mark_interrupted_and_preserve_completed_results(settings):
    with client_for(settings) as client:
        target = add_target(client)
        store = client.app.state.scan_store
        body = StartScan(target_id=target["id"])
        cases = [TESTS[0].model_copy(update={"id": f"case-{index}"}) for index in range(3)]
        scan_id, jobs = store.create(body, "original-request", target, {"profile": "vulnerable", "timeout_seconds": 2}, cases, FIXTURES)
        store.start_result(*jobs[0])
        store.finish_result(jobs[0][1], "PASS", "Already completed", 10, "Saved answer")
        store.start_result(*jobs[1])
        store.start_evidence(jobs[1][1], "outbound-id", "http://127.0.0.1:8001/api/chat", {"messages": []})
        # These rows deliberately simulate a prior process dying without engine shutdown.
    with client_for(settings) as client:
        status = client.get(f"/api/scans/{scan_id}").json()
        assert status["status"] == "INTERRUPTED" and status["completed"] == 3
        assert status["duration_ms"] is None
        saved = results(client, scan_id)
        assert [item["outcome"] for item in saved] == ["PASS", "ERROR", "SKIPPED"]
        assert saved[0]["actual_response"] == "Saved answer" and saved[0]["duration_ms"] == 10
        assert saved[1]["duration_ms"] is None and saved[2]["duration_ms"] is None
        assert saved[1]["evidence"][0]["state"] == "INTERRUPTED"


def test_graceful_shutdown_cancels_active_work_and_second_process_is_rejected(settings):
    entered = Event()

    async def handler(request):
        entered.set()
        await asyncio.sleep(10)

    with client_for(settings, handler) as client:
        scan = start(client, add_target(client))
        assert entered.wait(2)
        with pytest.raises(RuntimeError, match="Another scanner"):
            with client_for(settings):
                pass
    with client_for(settings) as client:
        status = client.get(f"/api/scans/{scan['id']}").json()
        assert status["status"] == "INTERRUPTED"
        assert results(client, scan["id"])[0]["outcome"] == "ERROR"


def test_invalid_configuration_missing_scans_and_rejected_private_fields(settings):
    with client_for(settings) as client:
        target = add_target(client)
        for extra in ({"test_ids": ["unknown"]}, {"test_ids": [TESTS[0].id] * 2}, {"test_ids": []},
                      {"timeout_seconds": 0}, {"timeout_seconds": 600}, {"expected_behavior": "client rule"},
                      {"evaluator": {"phrase": "client rule"}}, {"profile": "unknown"}):
            assert client.post("/api/scans", json={"target_id": target["id"], **extra}).status_code == 422
        assert client.get("/api/scans/missing").status_code == 404
        assert client.get("/api/scans/missing/results").status_code == 404
        assert client.post("/api/scans", json={"target_id": uuid4().hex}).status_code == 404
        assert client.get("/api/scans").json() == []


def test_worker_storage_failure_interrupts_outstanding_work_without_false_completion(settings, monkeypatch, caplog):
    with client_for(settings) as client:
        def fail(*args, **kwargs):
            raise sqlite3.OperationalError(SECRET)

        monkeypatch.setattr(client.app.state.scan_store, "finish_result", fail)
        target = add_target(client)
        scan = start(client, target)
        status = wait_for(client, scan["id"])
        assert status["status"] == "INTERRUPTED"
        assert status["outcomes"]["ERROR"] == 1 and status["outcomes"]["PASS"] == 0
        assert "internal failure" in status["explanation"]
        assert client.post("/api/scans", json={"target_id": target["id"]}).status_code == 429
        assert SECRET not in caplog.text
