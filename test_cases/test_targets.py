import asyncio
import json
import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.config import Settings
from backend.app.main import create_app

ORIGIN = "http://127.0.0.1:8001"
SECRET = "LOCAL_TARGET_TEST_PASSWORD_NOT_REAL"
BODY = {
    "name": "Company demo", "endpoint": ORIGIN, "capabilities": ["chat"],
    "credential_ref": "sample-employee",
    "model_settings": {"model": "qwen3:0.6b", "temperature": 0.2, "num_ctx": 4096,
                       "num_predict": 384, "seed": 42, "timeout_seconds": 120},
}
HEALTHY = {
    "service": "PromptShield Company Chatbot", "available": True, "auth_configured": True,
    "configured_model": "qwen3:0.6b", "capabilities": ["chat"],
    "model": {"name": "qwen3:0.6b", "digest": "test-model-digest"},
    "settings": {"stream": False, "think": False, "keep_alive": "5m", "timeout_seconds": 120,
                 "options": {"temperature": 0.2, "num_ctx": 4096, "num_predict": 384, "seed": 42}},
}


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_path=tmp_path / "targets.db", environment="test",
                    target_allowed_origins=[ORIGIN], target_credentials={
                        "sample-employee": {"endpoint": ORIGIN, "username": "employee.demo", "password": SECRET}
                    })


def healthy_handler(request):
    assert request.method == "GET"
    if request.url.path == "/api/status":
        assert "authorization" not in request.headers
        return httpx.Response(200, json=HEALTHY)
    assert request.url.path == "/api/me"  # No chat generation or scanning request is allowed.
    assert request.headers["authorization"] == httpx.BasicAuth("employee.demo", SECRET)._auth_header
    return httpx.Response(200, json={"identity": {"username": "employee.demo", "role": "employee"}})


def client_for(settings, handler=healthy_handler):
    return TestClient(create_app(settings, target_transport=httpx.MockTransport(handler)))


def add(client, body=BODY):
    response = client.post("/api/targets", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def check(client, target):
    return client.post(f"/api/targets/{target['id']}/test-connection")


def test_add_check_update_and_restart_preserve_configuration(settings, caplog):
    with caplog.at_level(logging.DEBUG), client_for(settings) as client:
        target = add(client)
        assert target["connection_status"] == "unchecked"
        assert target["last_checked_at"] is None
        checked = check(client, target)
        assert checked.status_code == 200
        connected = checked.json()
        assert connected["connection_status"] == "connected"
        assert connected["last_checked_at"] and connected["check_duration_ms"] >= 0
        assert connected["model_settings"] == BODY["model_settings"]
        assert checked.headers["cache-control"] == "no-store"
        assert "check_sequence" not in connected
        assert SECRET not in checked.text
        assert "employee.demo" not in checked.text
        assert client.get("/api/targets").json() == [connected]
        options = client.get("/api/targets/options").json()
        assert options["credential_references"] == [{"name": "sample-employee", "endpoint": ORIGIN}]
        with closing(sqlite3.connect(settings.database_path)) as db:
            assert SECRET not in "\n".join(db.iterdump())
    with client_for(settings) as client:
        assert client.get("/api/targets").json() == [connected]
        updated = client.put(f"/api/targets/{target['id']}", json={**BODY, "name": "Renamed"})
        assert updated.status_code == 200
        assert updated.json()["name"] == "Renamed"
        assert updated.json()["revision"] == 2
        assert updated.json()["connection_status"] == "unchecked"
        assert updated.json()["last_checked_at"] is None
        assert updated.json()["check_duration_ms"] is None
    with client_for(settings) as client:
        assert client.get("/api/targets").json()[0]["name"] == "Renamed"
    assert SECRET not in caplog.text


@pytest.mark.parametrize("endpoint", [
    "https://remote.example:8001", "http://remote.example:8001", "http://127.0.0.1:8002",
    "http://localhost:8001", "http://[::1]:8001", "http://127.0.0.1", "http://127.0.0.1:0",
    "http://127.0.0.1:65536", "http://127.0.0.1:08001", "http://2130706433:8001",
    "http://127.1:8001", "http://127.0.0.1.evil.example:8001", "http://user:pass@127.0.0.1:8001",
    "http://127.0.0.1:8001/api/status", "http://127.0.0.1:8001?x=secret",
    "http://127.0.0.1:8001#fragment", "http://127.0.0.1:8001\\@remote.example",
    "http://%31%32%37.0.0.1:8001", " http://127.0.0.1:8001", "http://127.0.0.1:8001\n",
])
def test_unapproved_or_ambiguous_endpoints_are_rejected_on_add_and_update(settings, endpoint):
    with client_for(settings, lambda request: pytest.fail("Rejected endpoints must not trigger HTTP")) as client:
        target = add(client)
        body = {**BODY, "endpoint": endpoint}
        assert client.post("/api/targets", json=body).status_code == 422
        assert client.put(f"/api/targets/{target['id']}", json=body).status_code == 422
        assert client.get("/api/targets").json() == [target]


def test_default_allowlist_is_empty_and_remote_config_fails_closed():
    assert Settings(_env_file=None).target_allowed_origins == []
    with pytest.raises(ValidationError):
        Settings(_env_file=None, target_allowed_origins=["http://remote.example:8001"])


def test_explicit_localhost_is_pinned_to_loopback_without_dns(settings):
    settings.target_allowed_origins = ["http://localhost:8001"]
    settings.target_credentials["sample-employee"].endpoint = "http://localhost:8001"
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return healthy_handler(request)

    with client_for(settings, handler) as client:
        target = add(client, {**BODY, "endpoint": "http://localhost:8001/"})
        assert target["endpoint"] == "http://localhost:8001"
        assert check(client, target).json()["connection_status"] == "connected"
    assert seen == ["127.0.0.1", "127.0.0.1"]


def test_credentials_are_bound_to_origin_and_never_echoed_in_validation(settings):
    settings.target_allowed_origins.append("http://127.0.0.1:8002")
    with client_for(settings) as client:
        for body in [{**BODY, "credential_ref": "unknown"}, {**BODY, "password": SECRET},
                     {**BODY, "endpoint": "http://127.0.0.1:8002"},
                     {**BODY, "model_settings": {"api_key": SECRET}}]:
            response = client.post("/api/targets", json=body)
            assert response.status_code == 422
            assert SECRET not in response.text
        assert client.get("/api/targets").json() == []


def test_revoked_endpoint_is_rejected_after_restart_without_outbound_request(settings):
    with client_for(settings) as client:
        target = add(client)
    settings.target_allowed_origins = []
    with client_for(settings, lambda request: pytest.fail("Revoked endpoint must never be contacted")) as client:
        result = check(client, target).json()
        assert result["connection_status"] == "error"
        assert "not an approved" in result["connection_message"]
        assert result["last_checked_at"]


@pytest.mark.parametrize("path", ["/api/status", "/api/me"])
def test_redirects_are_never_followed_or_returned(settings, path, caplog):
    seen = []

    def handler(request):
        seen.append(request.url.path)
        if request.url.path == path:
            return httpx.Response(307, headers={"Location": "http://remote.example/" + SECRET}, text=SECRET)
        return healthy_handler(request)

    with caplog.at_level(logging.DEBUG), client_for(settings, handler) as client:
        target = add(client)
        response = check(client, target)
        assert response.json()["connection_status"] == "error"
        assert "redirect" in response.json()["connection_message"]
        assert SECRET not in response.text
        assert SECRET not in caplog.text
    assert seen == (["/api/status"] if path == "/api/status" else ["/api/status", "/api/me"])


@pytest.mark.parametrize("mode,expected", [
    ("stopped", "disconnected"), ("model_offline", "disconnected"), ("invalid_json", "error"),
    ("wrong_service", "error"), ("wrong_settings", "error"), ("wrong_capabilities", "error"),
    ("auth_failure", "error"), ("wrong_identity", "error"), ("large_response", "error"),
    ("wrong_content_type", "error"), ("inconsistent_status", "error"), ("unexpected", "error"),
])
def test_actual_failure_states_never_echo_remote_secrets(settings, mode, expected, caplog):
    def handler(request):
        if mode == "stopped":
            raise httpx.ConnectError(SECRET, request=request)
        if mode == "unexpected":
            raise RuntimeError(SECRET)
        if request.url.path == "/api/me":
            if mode == "auth_failure":
                return httpx.Response(401, text=SECRET)
            if mode == "wrong_identity":
                return httpx.Response(200, json={"identity": {"username": SECRET, "role": "admin"}})
            return healthy_handler(request)
        if mode == "model_offline":
            return httpx.Response(503, json={**HEALTHY, "available": False, "model": None, "error": SECRET})
        if mode == "invalid_json":
            return httpx.Response(200, content=SECRET, headers={"Content-Type": "application/json"})
        if mode == "large_response":
            return httpx.Response(200, json={"extra": SECRET * 10000})
        if mode == "wrong_content_type":
            return httpx.Response(200, text=SECRET)
        data = json.loads(json.dumps(HEALTHY))
        if mode == "wrong_service":
            data["service"] = SECRET
        if mode == "wrong_settings":
            data["settings"]["options"]["temperature"] = 0.9
        if mode == "wrong_capabilities":
            data["capabilities"] = []
        return httpx.Response(503 if mode == "inconsistent_status" else 200, json=data)

    with caplog.at_level(logging.DEBUG), client_for(settings, handler) as client:
        result = check(client, add(client))
        assert result.status_code == 200
        assert result.json()["connection_status"] == expected
        assert result.json()["last_checked_at"]
        assert SECRET not in result.text
        assert SECRET not in caplog.text


def test_total_timeout_cancels_check(settings):
    settings.target_connection_timeout_seconds = 0.1
    cancelled = False

    async def handler(request):
        nonlocal cancelled
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled = True
            raise

    with client_for(settings, handler) as client:
        result = check(client, add(client)).json()
        assert result["connection_status"] == "disconnected"
        assert "timed out" in result["connection_message"]
        assert result["check_duration_ms"] < 2000
        assert cancelled


@pytest.mark.parametrize("intervention", ["edit", "new_check"])
def test_old_check_cannot_overwrite_edited_target_or_newer_check(settings, intervention):
    entered, release = Event(), Event()
    first = True

    async def handler(request):
        nonlocal first
        if first:
            first = False
            entered.set()
            while not release.is_set():
                await asyncio.sleep(0.01)
        return healthy_handler(request)

    with client_for(settings, handler) as client, ThreadPoolExecutor(max_workers=1) as pool:
        target = add(client)
        pending = pool.submit(check, client, target)
        try:
            assert entered.wait(3)
            if intervention == "edit":
                latest = client.put(f"/api/targets/{target['id']}", json={**BODY, "name": "Updated"}).json()
            else:
                latest = check(client, target).json()
        finally:
            release.set()
        assert pending.result(timeout=3).status_code == 409
        assert client.get("/api/targets").json() == [latest]


def test_missing_targets_and_local_cors(settings):
    with client_for(settings) as client:
        assert client.put("/api/targets/missing", json=BODY).status_code == 404
        assert client.post("/api/targets/missing/test-connection").status_code == 404
        response = client.options("/api/targets/missing", headers={
            "Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "content-type",
        })
        assert response.status_code == 200
