"""Review projections and append-only audit history, separate from scanner evidence."""

import hashlib
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from .target_store import utc_now

STATES = ("Pending", "Confirmed", "Dismissed", "Needs Investigation")
SEVERITIES = ("Critical", "High", "Medium", "Low")


class ReviewConflict(Exception):
    def __init__(self, current):
        self.current = current


class ReviewStore:
    def __init__(self, path):
        self.path = path

    def connect(self):
        db = sqlite3.connect(f"{self.path.as_uri()}?mode=rw", uri=True, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize(self):
        with closing(self.connect()) as db, db:
            version = db.execute("SELECT value FROM app_metadata WHERE key='review_schema_version'").fetchone()
            if version and version[0] != "1":
                raise RuntimeError("Unsupported review schema version")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS reviewer_sessions (
                    token_hash TEXT PRIMARY KEY, reviewer TEXT NOT NULL,
                    auth_binding TEXT NOT NULL, expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS finding_reviews (
                    finding_id TEXT PRIMARY KEY REFERENCES scan_findings(id),
                    state TEXT NOT NULL DEFAULT 'Pending' CHECK(state IN ('Pending','Confirmed','Dismissed','Needs Investigation')),
                    reviewed_severity TEXT CHECK(reviewed_severity IN ('Critical','High','Medium','Low')),
                    version INTEGER NOT NULL DEFAULT 0 CHECK(version >= 0),
                    updated_at TEXT, updated_by TEXT
                );
                CREATE TABLE IF NOT EXISTS review_history (
                    id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES scan_findings(id),
                    reviewer TEXT NOT NULL, timestamp TEXT NOT NULL,
                    previous_values TEXT NOT NULL, new_values TEXT NOT NULL,
                    reason TEXT NOT NULL, comment TEXT NOT NULL, version INTEGER NOT NULL,
                    UNIQUE(finding_id, version)
                );
                CREATE TRIGGER IF NOT EXISTS review_history_no_update BEFORE UPDATE ON review_history
                    BEGIN SELECT RAISE(ABORT, 'Review history is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS review_history_no_delete BEFORE DELETE ON review_history
                    BEGIN SELECT RAISE(ABORT, 'Review history is append-only'); END;
                CREATE INDEX IF NOT EXISTS review_history_finding ON review_history(finding_id, version);
            """)
            db.execute("INSERT OR IGNORE INTO app_metadata VALUES ('review_schema_version', '1')")

    def create_session(self, reviewer, auth_binding):
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(hours=8)).isoformat()
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM reviewer_sessions WHERE expires_at <= ?", (utc_now(),))
            db.execute("INSERT INTO reviewer_sessions VALUES (?, ?, ?, ?)",
                       (hashlib.sha256(token.encode()).hexdigest(), reviewer, auth_binding, expires))
        return {"token": token, "reviewer": reviewer, "expires_at": expires}

    def session(self, token, auth_binding):
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM reviewer_sessions WHERE token_hash=? AND auth_binding=? AND expires_at>?",
                             (hashlib.sha256(token.encode()).hexdigest(), auth_binding, utc_now())).fetchone()
            return {"reviewer": row["reviewer"], "expires_at": row["expires_at"]} if row else None

    def logout(self, token):
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM reviewer_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    @staticmethod
    def current(db, finding_id):
        row = db.execute("SELECT * FROM finding_reviews WHERE finding_id=?", (finding_id,)).fetchone()
        return dict(row) if row else {"finding_id": finding_id, "state": "Pending", "reviewed_severity": None,
                                     "version": 0, "updated_at": None, "updated_by": None}

    def detail(self, finding_id):
        with closing(self.connect()) as db:
            finding = db.execute("SELECT * FROM scan_findings WHERE id=?", (finding_id,)).fetchone()
            if finding is None:
                return None
            review = self.current(db, finding_id)
            history = [dict(row) for row in db.execute("SELECT * FROM review_history WHERE finding_id=? ORDER BY version", (finding_id,))]
            for item in history:
                item["previous_values"] = json.loads(item["previous_values"])
                item["new_values"] = json.loads(item["new_values"])
            result = db.execute("SELECT outcome, explanation FROM scan_results WHERE id=?", (finding["result_id"],)).fetchone()
            # Older findings may predate automatic severity; never invent a classification.
            original = dict(finding)
            automatic = {"severity": original.get("severity"), "rule_id": original.get("severity_rule_id"),
                         "rule_version": original.get("severity_rule_version"),
                         "outcome": result["outcome"], "evaluator_explanation": result["explanation"]}
            return {"scan_id": finding["scan_id"], "review": review, "history": history, "automatic": automatic}

    def list_findings(self, state=None, limit=100, offset=0):
        with closing(self.connect()) as db:
            rows = db.execute("""SELECT f.id, f.scan_id, f.title, f.created_at,
                COALESCE(r.state, 'Pending') AS review_state, r.reviewed_severity, COALESCE(r.version, 0) AS version
                FROM scan_findings f LEFT JOIN finding_reviews r ON r.finding_id=f.id
                WHERE (? IS NULL OR COALESCE(r.state, 'Pending')=?)
                ORDER BY f.created_at DESC, f.id LIMIT ? OFFSET ?""", (state, state, limit, offset)).fetchall()
            return [dict(row) for row in rows]

    def update(self, finding_id, reviewer, expected_version, state, reviewed_severity, reason, comment):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM scan_findings WHERE id=?", (finding_id,)).fetchone() is None:
                raise KeyError(finding_id)
            current = self.current(db, finding_id)
            if current["version"] != expected_version:
                raise ReviewConflict(current)
            severity_changed = reviewed_severity != current["reviewed_severity"]
            dismissal = state == "Dismissed" and state != current["state"]
            if (severity_changed or dismissal) and not reason.strip():
                raise ValueError("A reason is required for dismissal or any reviewed-severity change, including clearing an override.")
            if state == current["state"] and not severity_changed and not comment.strip():
                raise ValueError("Change review state or severity, or add a comment.")
            previous = {key: current[key] for key in ("state", "reviewed_severity", "version")}
            new = {"state": state, "reviewed_severity": reviewed_severity, "version": expected_version + 1}
            now = utc_now()
            db.execute("""INSERT INTO finding_reviews VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET state=excluded.state, reviewed_severity=excluded.reviewed_severity,
                version=excluded.version, updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                (finding_id, state, reviewed_severity, new["version"], now, reviewer))
            db.execute("INSERT INTO review_history VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (uuid4().hex, finding_id, reviewer, now, json.dumps(previous), json.dumps(new),
                        reason.strip(), comment.strip(), new["version"]))
        return self.detail(finding_id)
