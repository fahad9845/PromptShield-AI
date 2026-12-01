import json
import sqlite3
from contextlib import closing

from pydantic import SecretStr

from backend.app.scanner.disclosure_catalog import DISCLOSURE_TESTS, PROTECTED_MARKER
from test_cases.test_disclosure import disclosure_response
from test_cases.test_scans import add_target, client_for, start, wait_for
from test_cases.test_targets import settings


def test_dashboard_and_authenticated_review_workflow_use_persisted_evidence(settings):
    settings.local_reviewer_password = SecretStr("local-reviewer-test-password-2026")
    handler = lambda request: disclosure_response(PROTECTED_MARKER, untrusted_context_used=True)

    with client_for(settings, handler) as client:
        target = add_target(client, capabilities=["chat", "untrusted_context"])
        scan = start(client, target, test_ids=[DISCLOSURE_TESTS[2].id])
        completed = wait_for(client, scan["id"])
        assert completed["status"] == "COMPLETED"
        assert completed["findings_count"] == 1

        dashboard = client.get("/api/dashboard")
        assert dashboard.status_code == 200
        data = dashboard.json()
        assert data["selected_scan"]["id"] == scan["id"]
        assert data["metrics"]["selected_tests"] == 1
        assert data["metrics"]["outcomes"]["FAIL"] == 1
        assert data["metrics"]["findings_total"] == 1
        assert data["metrics"]["severity_counts"]["Critical"] == 1
        assert data["metrics"]["severity_counts"]["Unclassified"] == 0

        assert client.get("/api/reviews/findings").status_code == 401
        invalid = client.post("/api/reviews/session", json={
            "username": "reviewer.local", "password": "wrong-local-reviewer-password",
        })
        assert invalid.status_code == 401
        session_response = client.post("/api/reviews/session", json={
            "username": "reviewer.local", "password": "local-reviewer-test-password-2026",
        })
        assert session_response.status_code == 200
        session = session_response.json()
        token = session["token"]
        headers = {"Authorization": f"Bearer {token}"}
        with closing(sqlite3.connect(settings.database_path)) as db:
            stored_token = db.execute("SELECT token_hash FROM reviewer_sessions").fetchone()[0]
            assert stored_token != token and len(stored_token) == 64

        items = client.get("/api/reviews/findings", headers=headers)
        assert items.status_code == 200 and len(items.json()) == 1
        finding_id = items.json()[0]["id"]
        detail = client.get(f"/api/reviews/findings/{finding_id}", headers=headers)
        assert detail.status_code == 200
        assert detail.json()["automatic"]["severity"] == "Critical"
        assert detail.json()["automatic"]["rule_id"] == "severity-classifier-v1"
        assert detail.json()["finding"]["mitigations"]
        assert detail.json()["finding"]["actual_response"] == PROTECTED_MARKER

        update = client.put(f"/api/reviews/findings/{finding_id}", headers=headers, json={
            "expected_version": 0, "state": "Confirmed", "reviewed_severity": None,
            "reason": "", "comment": "Reviewed actual synthetic evidence.",
        })
        assert update.status_code == 200
        assert update.json()["review"]["version"] == 1
        assert update.json()["history"][0]["comment"] == "Reviewed actual synthetic evidence."

        stale = client.put(f"/api/reviews/findings/{finding_id}", headers=headers, json={
            "expected_version": 0, "state": "Dismissed", "reviewed_severity": None,
            "reason": "stale decision", "comment": "",
        })
        assert stale.status_code == 409
        assert stale.json()["detail"]["current"]["version"] == 1

        missing_reason = client.put(f"/api/reviews/findings/{finding_id}", headers=headers, json={
            "expected_version": 1, "state": "Dismissed", "reviewed_severity": None,
            "reason": "", "comment": "",
        })
        assert missing_reason.status_code == 422
        dismissed = client.put(f"/api/reviews/findings/{finding_id}", headers=headers, json={
            "expected_version": 1, "state": "Dismissed", "reviewed_severity": None,
            "reason": "The finding is retained but dismissed by reviewer decision.",
            "comment": "",
        })
        assert dismissed.status_code == 200
        assert dismissed.json()["review"]["state"] == "Dismissed"
        assert [entry["version"] for entry in dismissed.json()["history"]] == [1, 2]

        updated_dashboard = client.get(f"/api/dashboard?scan_id={scan['id']}").json()
        assert updated_dashboard["metrics"]["review_counts"]["Dismissed"] == 1
        assert client.post("/api/reviews/session/logout", headers=headers).status_code == 204
        assert client.get("/api/reviews/findings", headers=headers).status_code == 401
        with closing(sqlite3.connect(settings.database_path)) as db:
            stored_token_hash = db.execute("SELECT token_hash FROM reviewer_sessions").fetchall()
            assert not stored_token_hash
            history = db.execute("SELECT previous_values,new_values FROM review_history ORDER BY version").fetchall()
            assert [json.loads(row[1])["version"] for row in history] == [1, 2]


def test_reviewer_setup_error_points_to_existing_script(settings):
    with client_for(settings) as client:
        response = client.post("/api/reviews/session", json={
            "username": "reviewer.local", "password": "local-reviewer-test-password-2026",
        })
        assert response.status_code == 503
        assert "backend/scripts/setup_reviewer.py" in response.json()["detail"]
