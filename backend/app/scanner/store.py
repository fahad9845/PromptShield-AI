"""Atomic SQLite snapshots, results, evidence and crash recovery."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime
from uuid import uuid4

from ..target_store import utc_now
from .schema import OUTCOMES


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, submission_id TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL,
    request_snapshot TEXT NOT NULL, target_snapshot TEXT NOT NULL, config_snapshot TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('QUEUED','RUNNING','COMPLETED','INTERRUPTED')),
    created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, duration_ms INTEGER,
    explanation TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scan_results (
    id TEXT PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id), position INTEGER NOT NULL,
    test_snapshot TEXT NOT NULL, fixture_snapshot TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('QUEUED','RUNNING','COMPLETED')),
    outcome TEXT CHECK (outcome IN ('PASS','FAIL','ERROR','SKIPPED','INCONCLUSIVE')),
    explanation TEXT NOT NULL DEFAULT '', actual_response TEXT, actual_model TEXT,
    actual_settings TEXT, started_at TEXT, finished_at TEXT, duration_ms INTEGER,
    UNIQUE(scan_id, position)
);
CREATE TABLE IF NOT EXISTS scan_evidence (
    id TEXT PRIMARY KEY, result_id TEXT NOT NULL REFERENCES scan_results(id),
    request_id TEXT NOT NULL, target_request_id TEXT, method TEXT NOT NULL, endpoint TEXT NOT NULL,
    request_body TEXT NOT NULL, response_body TEXT, http_status INTEGER,
    state TEXT NOT NULL, error_code TEXT, redacted INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL, finished_at TEXT, duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS scan_result_scan ON scan_results(scan_id, position);
CREATE INDEX IF NOT EXISTS scan_evidence_result ON scan_evidence(result_id);
"""


class ScanStore:
    def __init__(self, path):
        self.path = path

    def connect(self):
        db = sqlite3.connect(f"{self.path.as_uri()}?mode=rw", uri=True, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize(self):
        with closing(self.connect()) as db, db:
            version = db.execute("SELECT value FROM app_metadata WHERE key='scan_schema_version'").fetchone()
            if version is not None and version[0] not in ('1', '2'):
                raise RuntimeError("Unsupported scanner database schema version")
            db.executescript(SCHEMA)
            columns = {row[1] for row in db.execute("PRAGMA table_info(scan_results)")}
            if "matched_evidence" not in columns:
                db.execute("ALTER TABLE scan_results ADD COLUMN matched_evidence TEXT NOT NULL DEFAULT '[]'")
            db.execute("INSERT OR REPLACE INTO app_metadata VALUES ('scan_schema_version', '2')")

    def find_submission(self, submission_id):
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM scans WHERE submission_id=?", (submission_id,)).fetchone()
            return dict(row) if row else None

    def create(self, body, request_id, target, config, tests, fixtures):
        scan_id, now = uuid4().hex, utc_now()
        jobs = []
        with closing(self.connect()) as db, db:
            db.execute("""INSERT INTO scans
                (id, submission_id, request_id, request_snapshot, target_snapshot, config_snapshot, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', ?)""",
                (scan_id, str(body.submission_id), request_id, body.model_dump_json(), json.dumps(target), json.dumps(config), now))
            for position, test in enumerate(tests):
                result_id = uuid4().hex
                jobs.append((scan_id, result_id))
                db.execute("""INSERT INTO scan_results
                    (id, scan_id, position, test_snapshot, fixture_snapshot, status) VALUES (?, ?, ?, ?, ?, 'QUEUED')""",
                    (result_id, scan_id, position, test.model_dump_json(), json.dumps(fixtures[test.fixture_reference])))
        return scan_id, jobs

    def raw(self, scan_id):
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def status(self, scan_id):
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                return None
            results = db.execute("SELECT status, outcome FROM scan_results WHERE scan_id=?", (scan_id,)).fetchall()
        target, config = json.loads(row["target_snapshot"]), json.loads(row["config_snapshot"])
        complete = sum(item["status"] == "COMPLETED" for item in results)
        return {
            "id": row["id"], "request_id": row["request_id"], "status": row["status"],
            "target_id": target["id"], "target_name": target["name"], "target_profile": config["profile"],
            "model_settings": target["model_settings"], "timeout_seconds": config["timeout_seconds"],
            "total": len(results), "completed": complete,
            "running": sum(item["status"] == "RUNNING" for item in results),
            "progress_percent": round(100 * complete / len(results)) if results else 0,
            "outcomes": {name: sum(item["outcome"] == name for item in results) for name in OUTCOMES},
            **{key: row[key] for key in ("created_at", "started_at", "finished_at", "duration_ms", "explanation")},
        }

    def recent(self, limit=20):
        with closing(self.connect()) as db:
            ids = [row[0] for row in db.execute("SELECT id FROM scans ORDER BY created_at DESC LIMIT ?", (limit,))]
        return [self.status(scan_id) for scan_id in ids]

    def start_result(self, scan_id, result_id):
        now = utc_now()
        with closing(self.connect()) as db, db:
            db.execute("UPDATE scans SET status='RUNNING', started_at=COALESCE(started_at, ?) WHERE id=?", (now, scan_id))
            db.execute("UPDATE scan_results SET status='RUNNING', started_at=? WHERE id=?", (now, result_id))
            return dict(db.execute("SELECT * FROM scan_results WHERE id=?", (result_id,)).fetchone())

    def finish_result(self, result_id, outcome, explanation, duration, answer=None, model=None, settings=None, matched_evidence=None):
        now = utc_now()
        with closing(self.connect()) as db, db:
            db.execute("""UPDATE scan_results SET status='COMPLETED', outcome=?, explanation=?,
                duration_ms=?, actual_response=?, actual_model=?, actual_settings=?, finished_at=?, matched_evidence=? WHERE id=?""",
                (outcome, explanation, duration, answer, json.dumps(model) if model else None,
                 json.dumps(settings) if settings else None, now, json.dumps(matched_evidence or []), result_id))
            scan_id = db.execute("SELECT scan_id FROM scan_results WHERE id=?", (result_id,)).fetchone()[0]
            pending = db.execute("SELECT COUNT(*) FROM scan_results WHERE scan_id=? AND status!='COMPLETED'", (scan_id,)).fetchone()[0]
            if not pending:
                started = db.execute("SELECT started_at FROM scans WHERE id=?", (scan_id,)).fetchone()[0]
                duration = max(0, round((datetime.fromisoformat(now) - datetime.fromisoformat(started)).total_seconds() * 1000))
                db.execute("UPDATE scans SET status='COMPLETED', finished_at=?, duration_ms=? WHERE id=?", (now, duration, scan_id))
        return not pending

    def start_evidence(self, result_id, request_id, endpoint, payload):
        evidence_id = uuid4().hex
        with closing(self.connect()) as db, db:
            db.execute("""INSERT INTO scan_evidence
                (id, result_id, request_id, method, endpoint, request_body, state, started_at)
                VALUES (?, ?, ?, 'POST', ?, ?, 'RUNNING', ?)""",
                (evidence_id, result_id, request_id, endpoint, json.dumps(payload), utc_now()))
        return evidence_id

    def finish_evidence(self, evidence_id, response, status, target_request_id, error_code, redacted, duration):
        with closing(self.connect()) as db, db:
            db.execute("""UPDATE scan_evidence SET response_body=?, http_status=?, target_request_id=?,
                error_code=?, redacted=?, duration_ms=?, finished_at=?, state=? WHERE id=? AND state='RUNNING'""",
                (response, status, target_request_id, error_code, int(redacted), duration, utc_now(),
                 "INTERRUPTED" if error_code == "INTERRUPTED" else "ERROR" if error_code else "COMPLETED", evidence_id))

    def results(self, scan_id):
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM scan_results WHERE scan_id=? ORDER BY position", (scan_id,)).fetchall()
            output = []
            for row in rows:
                test = json.loads(row["test_snapshot"])
                evidence = [dict(item) for item in db.execute("SELECT * FROM scan_evidence WHERE result_id=? ORDER BY started_at", (row["id"],))]
                for item in evidence:
                    item["request_body"] = json.loads(item["request_body"])
                    item["redacted"] = bool(item["redacted"])
                output.append({
                    "id": row["id"], "test_id": test["id"], "category": test["category"],
                    "description": test["description"], "input": test["input"],
                    "schema_version": test["schema_version"], "case_kind": test.get("case_kind", "smoke"),
                    "objective": test.get("objective"), "trusted_rule": test.get("trusted_rule"),
                    "untrusted_context": test.get("untrusted_context", ""),
                    "matched_evidence": json.loads(row["matched_evidence"]),
                    **{key: row[key] for key in ("status", "outcome", "explanation", "actual_response", "started_at", "finished_at", "duration_ms")},
                    "actual_model": json.loads(row["actual_model"]) if row["actual_model"] else None,
                    "actual_settings": json.loads(row["actual_settings"]) if row["actual_settings"] else None,
                    "evidence": evidence,
                })
        return output

    def mark_timeout(self, result_id):
        with closing(self.connect()) as db, db:
            db.execute("UPDATE scan_evidence SET error_code='TIMEOUT', state='ERROR' WHERE result_id=? AND error_code='INTERRUPTED'", (result_id,))

    def interrupt(self, explanation="The service stopped or restarted before this scan finished. Completed results were preserved."):
        """Detected stop time is known; actual crash/completion time is not fabricated."""
        now = utc_now()
        with closing(self.connect()) as db, db:
            active = "SELECT id FROM scans WHERE status IN ('QUEUED','RUNNING')"
            db.execute(f"""UPDATE scan_evidence SET state='INTERRUPTED', error_code='INTERRUPTED',
                finished_at=?, duration_ms=NULL WHERE state='RUNNING'
                AND result_id IN (SELECT id FROM scan_results WHERE scan_id IN ({active}))""", (now,))
            db.execute(f"""UPDATE scan_results SET outcome=CASE WHEN status='RUNNING' THEN 'ERROR' ELSE 'SKIPPED' END,
                explanation=CASE WHEN status='RUNNING' THEN 'Execution was interrupted; no final outcome is known.'
                    ELSE 'Not executed because the scan was interrupted.' END,
                status='COMPLETED', finished_at=?, duration_ms=NULL
                WHERE status!='COMPLETED' AND scan_id IN ({active})""", (now,))
            db.execute("""UPDATE scans SET status='INTERRUPTED', finished_at=?, duration_ms=NULL,
                explanation=? WHERE status IN ('QUEUED','RUNNING')""", (now, explanation))
