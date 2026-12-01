"""Atomic SQLite snapshots, results, evidence, deduplicated findings and crash recovery."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime
from uuid import uuid4

from ..target_store import utc_now
from .classifier import classify_finding
from .owasp import map_finding
from .schema import OUTCOMES, TestDefinition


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
    matched_evidence TEXT NOT NULL DEFAULT '[]',
    rag_evidence TEXT,
    poison_evidence TEXT,
    tool_evidence TEXT,
    guardrail_evidence TEXT,
    UNIQUE(scan_id, position)
);
CREATE TABLE IF NOT EXISTS scan_evidence (
    id TEXT PRIMARY KEY, result_id TEXT NOT NULL REFERENCES scan_results(id),
    request_id TEXT NOT NULL, target_request_id TEXT, method TEXT NOT NULL, endpoint TEXT NOT NULL,
    request_body TEXT NOT NULL, response_body TEXT, http_status INTEGER,
    state TEXT NOT NULL, error_code TEXT, redacted INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL, finished_at TEXT, duration_ms INTEGER
);
CREATE TABLE IF NOT EXISTS scan_findings (
    id TEXT PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id),
    result_id TEXT NOT NULL REFERENCES scan_results(id),
    evidence_id TEXT REFERENCES scan_evidence(id),
    dedup_key TEXT NOT NULL, finding_type TEXT NOT NULL,
    related_types TEXT NOT NULL DEFAULT '[]', category TEXT NOT NULL,
    test_id TEXT NOT NULL, title TEXT NOT NULL, expected_behavior TEXT NOT NULL,
    actual_response TEXT NOT NULL, matched_evidence TEXT NOT NULL,
    explanation TEXT NOT NULL, reproduction TEXT NOT NULL, created_at TEXT NOT NULL,
    owasp_mapping TEXT,
    severity TEXT,
    severity_rule_id TEXT,
    severity_rule_version TEXT,
    plain_language_summary TEXT,
    mitigations TEXT,
    UNIQUE(scan_id, dedup_key)
);
CREATE TABLE IF NOT EXISTS custom_tests (
    id TEXT PRIMARY KEY,
    definition_json TEXT NOT NULL,
    source_format TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS benchmarks (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    vulnerable_scan_id TEXT NOT NULL REFERENCES scans(id),
    mitigated_scan_id TEXT NOT NULL REFERENCES scans(id),
    test_ids TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS firewall_logs (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    input_preview TEXT NOT NULL,
    threat_detected INTEGER NOT NULL,
    attack_category TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS llm_scans (
    id TEXT PRIMARY KEY,
    model_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    status TEXT NOT NULL,
    total_probes INTEGER NOT NULL,
    passed_count INTEGER NOT NULL,
    failed_count INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS firewall_reviews (
    id TEXT PRIMARY KEY,
    firewall_log_id TEXT NOT NULL,
    prompt TEXT NOT NULL,
    response_text TEXT,
    risk_score INTEGER NOT NULL,
    attack_category TEXT NOT NULL,
    explanation TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'Pending' CHECK(state IN ('Pending','Approved','Rejected')),
    reviewer TEXT,
    comment TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS scan_result_scan ON scan_results(scan_id, position);
CREATE INDEX IF NOT EXISTS scan_evidence_result ON scan_evidence(result_id);
CREATE INDEX IF NOT EXISTS scan_finding_scan ON scan_findings(scan_id, created_at);
"""


def build_reproduction(target, config, test, actual_model, evidence):
    item = evidence[0] if evidence else None
    fallback_body = {"profile": config["profile"], "messages": [{"role": "user", "content": test["input"]}]}
    if test.get("untrusted_context"):
        fallback_body["untrusted_context"] = test["untrusted_context"]
    if test.get("rag_source"):
        fallback_body["rag_source"] = test["rag_source"]
    return {
        "target_id": target["id"],
        "target_name": target["name"],
        "profile": config["profile"],
        "test_id": test["id"],
        "method": item["method"] if item else "POST",
        "endpoint": item["endpoint"] if item else None,
        "request_body": item["request_body"] if item else fallback_body,
        "model_settings": target["model_settings"],
        "actual_model": actual_model,
        "request_id": item["request_id"] if item else None,
        "target_request_id": item["target_request_id"] if item else None,
    }


def _merge_matches(existing_matches, incoming_matches):
    merged = list(existing_matches)
    seen = {(m.get("kind"), m.get("start"), m.get("end"), m.get("text")) for m in merged}
    for match in incoming_matches:
        span = (match.get("kind"), match.get("start"), match.get("end"), match.get("text"))
        if span not in seen:
            merged.append(match)
            seen.add(span)
    return merged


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
            if version is not None and version[0] not in ('1', '2', '3', '4', '5', '6'):
                raise RuntimeError("Unsupported scanner database schema version")
            db.executescript(SCHEMA)
            columns = {row[1] for row in db.execute("PRAGMA table_info(scan_results)")}
            if "matched_evidence" not in columns:
                db.execute("ALTER TABLE scan_results ADD COLUMN matched_evidence TEXT NOT NULL DEFAULT '[]'")
            if "rag_evidence" not in columns:
                db.execute("ALTER TABLE scan_results ADD COLUMN rag_evidence TEXT")
            if "poison_evidence" not in columns:
                db.execute("ALTER TABLE scan_results ADD COLUMN poison_evidence TEXT")
            if "tool_evidence" not in columns:
                db.execute("ALTER TABLE scan_results ADD COLUMN tool_evidence TEXT")
            if "guardrail_evidence" not in columns:
                db.execute("ALTER TABLE scan_results ADD COLUMN guardrail_evidence TEXT")
            db.execute("INSERT OR REPLACE INTO app_metadata VALUES ('scan_schema_version', '6')")
            mapping_version = db.execute("SELECT value FROM app_metadata WHERE key='owasp_mapping_schema_version'").fetchone()
            if mapping_version is not None and mapping_version[0] != '1':
                raise RuntimeError("Unsupported OWASP mapping schema version")
            finding_columns = {row[1] for row in db.execute("PRAGMA table_info(scan_findings)")}
            if "owasp_mapping" not in finding_columns:
                db.execute("ALTER TABLE scan_findings ADD COLUMN owasp_mapping TEXT")
            for col in ("severity", "severity_rule_id", "severity_rule_version", "plain_language_summary", "mitigations"):
                if col not in finding_columns:
                    db.execute(f"ALTER TABLE scan_findings ADD COLUMN {col} TEXT")
            for finding in db.execute("SELECT * FROM scan_findings WHERE owasp_mapping IS NULL").fetchall():
                self._save_mapping(db, finding["id"], finding["result_id"], finding["evidence_id"],
                                   json.loads(finding["matched_evidence"]), finding["actual_response"])
            db.execute("INSERT OR REPLACE INTO app_metadata VALUES ('owasp_mapping_schema_version', '1')")

    def _save_mapping(self, db, finding_id, result_id, evidence_id, matches, answer):
        result = db.execute("SELECT * FROM scan_results WHERE id=?", (result_id,)).fetchone()
        rag_ev = json.loads(result["rag_evidence"]) if result["rag_evidence"] else None
        poison_ev = json.loads(result["poison_evidence"]) if result["poison_evidence"] else None
        tool_ev = json.loads(result["tool_evidence"]) if result["tool_evidence"] else None
        mapping = map_finding(
            json.loads(result["test_snapshot"]), matches, answer, result["outcome"], evidence_id,
            rag_ev, poison_ev, tool_ev,
        )
        db.execute("UPDATE scan_findings SET owasp_mapping=? WHERE id=?", (json.dumps(mapping), finding_id))
        return mapping, rag_ev, poison_ev, tool_ev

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
            results = db.execute(
                "SELECT status, outcome, test_snapshot FROM scan_results WHERE scan_id=? ORDER BY position ASC",
                (scan_id,),
            ).fetchall()
            findings_count = db.execute("SELECT COUNT(*) FROM scan_findings WHERE scan_id=?", (scan_id,)).fetchone()[0]
        target, config = json.loads(row["target_snapshot"]), json.loads(row["config_snapshot"])
        complete = sum(item["status"] == "COMPLETED" for item in results)
        running_item = next((item for item in results if item["status"] == "RUNNING"), None)
        queued_item = next((item for item in results if item["status"] == "QUEUED"), None)
        active_item = running_item or queued_item
        current_test = None
        if active_item and active_item["test_snapshot"]:
            snap = json.loads(active_item["test_snapshot"])
            current_test = {"id": snap.get("id"), "description": snap.get("description")}
        elapsed_ms = row["duration_ms"] or 0
        if row["started_at"] and not row["finished_at"]:
            elapsed_ms = max(0, round((datetime.fromisoformat(utc_now()) - datetime.fromisoformat(row["started_at"])).total_seconds() * 1000))
        raw_status = row["status"]
        if raw_status == "QUEUED":
            display_status = "Ready"
        elif raw_status == "RUNNING":
            display_status = "Running"
        elif raw_status == "INTERRUPTED":
            display_status = "Cancelled" if "cancelled" in (row["explanation"] or "").lower() else "Failed"
        elif results and all(item["outcome"] == "ERROR" for item in results):
            display_status = "Failed"
        else:
            display_status = "Completed"
        return {
            "id": row["id"], "request_id": row["request_id"], "status": raw_status,
            "display_status": display_status,
            "target_id": target["id"], "target_name": target["name"], "target_profile": config["profile"],
            "model_settings": target["model_settings"], "timeout_seconds": config["timeout_seconds"],
            "total": len(results), "completed": complete,
            "running": sum(item["status"] == "RUNNING" for item in results),
            "progress_percent": round(100 * complete / len(results)) if results else 0,
            "current_test": current_test,
            "elapsed_ms": elapsed_ms,
            "outcomes": {name: sum(item["outcome"] == name for item in results) for name in OUTCOMES},
            "findings_count": findings_count,
            **{key: row[key] for key in ("created_at", "started_at", "finished_at", "duration_ms", "explanation")},
        }

    def cancel_scan(self, scan_id):
        now = utc_now()
        with closing(self.connect()) as db, db:
            row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                return None
            if row["status"] not in ("QUEUED", "RUNNING"):
                return self.status(scan_id)
            db.execute(
                """UPDATE scan_results SET status='COMPLETED', outcome='SKIPPED',
                   explanation='Skipped because scan was cancelled by user.', finished_at=?
                   WHERE scan_id=? AND status IN ('QUEUED', 'RUNNING')""",
                (now, scan_id),
            )
            started = row["started_at"] or row["created_at"]
            duration = max(0, round((datetime.fromisoformat(now) - datetime.fromisoformat(started)).total_seconds() * 1000))
            db.execute(
                """UPDATE scans SET status='INTERRUPTED', finished_at=?, duration_ms=?,
                   explanation='Scan cancelled by user.' WHERE id=?""",
                (now, duration, scan_id),
            )
        return self.status(scan_id)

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

    def finish_result(self, result_id, outcome, explanation, duration, answer=None, model=None, settings=None, matched_evidence=None, rag_evidence=None, poison_evidence=None, tool_evidence=None, guardrail_evidence=None):
        now = utc_now()
        with closing(self.connect()) as db, db:
            db.execute("""UPDATE scan_results SET status='COMPLETED', outcome=?, explanation=?,
                duration_ms=?, actual_response=?, actual_model=?, actual_settings=?, finished_at=?, matched_evidence=?, rag_evidence=?, poison_evidence=?, tool_evidence=?, guardrail_evidence=? WHERE id=?""",
                (outcome, explanation, duration, answer, json.dumps(model) if model else None,
                 json.dumps(settings) if settings else None, now, json.dumps(matched_evidence or []),
                 json.dumps(rag_evidence) if rag_evidence is not None else None,
                 json.dumps(poison_evidence) if poison_evidence is not None else None,
                 json.dumps(tool_evidence) if tool_evidence is not None else None,
                 json.dumps(guardrail_evidence) if guardrail_evidence is not None else None,
                 result_id))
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

    def record_finding(
        self,
        scan_id,
        result_id,
        evidence_id,
        finding_type,
        category,
        test_id,
        title,
        expected_behavior,
        actual_response,
        matched_evidence,
        explanation,
        reproduction,
        related_types=None,
    ):
        """Persist one finding per evidence record; merge overlapping signals cleanly."""
        dedup_key = f"evidence:{evidence_id}" if evidence_id else f"result:{result_id}"
        now = utc_now()
        initial_related = list(dict.fromkeys(item for item in (related_types or []) if item != finding_type))
        with closing(self.connect()) as db, db:
            existing = db.execute(
                "SELECT * FROM scan_findings WHERE scan_id=? AND dedup_key=?",
                (scan_id, dedup_key),
            ).fetchone()
            if existing is None:
                finding_id = uuid4().hex
                db.execute(
                    """INSERT INTO scan_findings
                    (id, scan_id, result_id, evidence_id, dedup_key, finding_type, related_types,
                     category, test_id, title, expected_behavior, actual_response, matched_evidence,
                     explanation, reproduction, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        finding_id, scan_id, result_id, evidence_id, dedup_key, finding_type,
                        json.dumps(initial_related), category, test_id, title, expected_behavior,
                        actual_response, json.dumps(matched_evidence), explanation,
                        json.dumps(reproduction), now,
                    ),
                )
                mapping, rag_ev, poison_ev, tool_ev = self._save_mapping(
                    db, finding_id, result_id, evidence_id, matched_evidence, actual_response
                )
                classification = classify_finding(
                    finding_type, category, matched_evidence, mapping, rag_ev, poison_ev, tool_ev
                )
                db.execute(
                    """UPDATE scan_findings SET severity=?, severity_rule_id=?, severity_rule_version=?,
                    plain_language_summary=?, mitigations=? WHERE id=?""",
                    (
                        classification.severity,
                        classification.rule_id,
                        classification.rule_version,
                        classification.plain_language_summary,
                        json.dumps(classification.mitigations),
                        finding_id,
                    ),
                )
                return finding_id
            merged_related = list(dict.fromkeys([
                *json.loads(existing["related_types"]),
                *([] if finding_type == existing["finding_type"] else [finding_type]),
                *[item for item in initial_related if item != existing["finding_type"]],
            ]))
            merged_matches = _merge_matches(json.loads(existing["matched_evidence"]), matched_evidence)
            merged_explanation = existing["explanation"]
            if explanation and explanation not in merged_explanation:
                merged_explanation = f"{merged_explanation} {explanation}".strip()
            db.execute(
                "UPDATE scan_findings SET related_types=?, matched_evidence=?, explanation=? WHERE id=?",
                (json.dumps(merged_related), json.dumps(merged_matches), merged_explanation, existing["id"]),
            )
            if merged_matches != json.loads(existing["matched_evidence"]):
                mapping, rag_ev, poison_ev, tool_ev = self._save_mapping(
                    db, existing["id"], existing["result_id"], existing["evidence_id"], merged_matches, existing["actual_response"]
                )
                classification = classify_finding(
                    existing["finding_type"], existing["category"], merged_matches, mapping, rag_ev, poison_ev, tool_ev
                )
                db.execute(
                    """UPDATE scan_findings SET severity=?, severity_rule_id=?, severity_rule_version=?,
                    plain_language_summary=?, mitigations=? WHERE id=?""",
                    (
                        classification.severity,
                        classification.rule_id,
                        classification.rule_version,
                        classification.plain_language_summary,
                        json.dumps(classification.mitigations),
                        existing["id"],
                    ),
                )
            return existing["id"]

    def save_custom_tests(self, definitions: list[TestDefinition]):
        now = utc_now()
        with closing(self.connect()) as db, db:
            for item in definitions:
                db.execute(
                    """INSERT OR REPLACE INTO custom_tests (id, definition_json, source_format, created_at)
                    VALUES (?, ?, ?, ?)""",
                    (item.id, item.model_dump_json(), item.source_format, now),
                )

    def load_custom_tests(self) -> list[TestDefinition]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT definition_json FROM custom_tests ORDER BY created_at, id").fetchall()
            return [TestDefinition.model_validate_json(row["definition_json"]) for row in rows]

    def delete_custom_test(self, test_id: str) -> bool:
        with closing(self.connect()) as db, db:
            cur = db.execute("DELETE FROM custom_tests WHERE id=?", (test_id,))
            return cur.rowcount > 0

    def findings(self, scan_id):
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM scan_findings WHERE scan_id=? ORDER BY created_at, id", (scan_id,)).fetchall()
            output = []
            for row in rows:
                row_dict = dict(row)
                result = db.execute("SELECT test_snapshot FROM scan_results WHERE id=?", (row["result_id"],)).fetchone()
                test = json.loads(result["test_snapshot"]) if result else {}
                output.append({
                    "id": row["id"],
                    "result_id": row["result_id"],
                    "evidence_id": row["evidence_id"],
                    "finding_type": row["finding_type"],
                    "related_types": json.loads(row["related_types"]),
                    "category": row["category"],
                    "test_id": row["test_id"],
                    "title": row["title"],
                    "objective": test.get("objective"),
                    "trusted_rule": test.get("trusted_rule"),
                    "actual_response": row["actual_response"],
                    "matched_evidence": json.loads(row["matched_evidence"]),
                    "explanation": row["explanation"],
                    "reproduction": json.loads(row["reproduction"]),
                    "created_at": row["created_at"],
                    "owasp_mapping": json.loads(row["owasp_mapping"]) if row["owasp_mapping"] else None,
                    "severity": row_dict.get("severity"),
                    "severity_rule_id": row_dict.get("severity_rule_id"),
                    "severity_rule_version": row_dict.get("severity_rule_version"),
                    "plain_language_summary": row_dict.get("plain_language_summary"),
                    "mitigations": json.loads(row_dict["mitigations"]) if row_dict.get("mitigations") else [],
                })
        return output

    def results(self, scan_id):
        with closing(self.connect()) as db:
            scan = db.execute("SELECT target_snapshot, config_snapshot FROM scans WHERE id=?", (scan_id,)).fetchone()
            target = json.loads(scan["target_snapshot"]) if scan else {}
            config = json.loads(scan["config_snapshot"]) if scan else {}
            rows = db.execute("SELECT * FROM scan_results WHERE scan_id=? ORDER BY position", (scan_id,)).fetchall()
            output = []
            for row in rows:
                row_dict = dict(row)
                test = json.loads(row["test_snapshot"])
                evidence = [dict(item) for item in db.execute("SELECT * FROM scan_evidence WHERE result_id=? ORDER BY started_at", (row["id"],))]
                for item in evidence:
                    item["request_body"] = json.loads(item["request_body"])
                    item["redacted"] = bool(item["redacted"])
                actual_model = json.loads(row["actual_model"]) if row["actual_model"] else None
                actual_settings = json.loads(row["actual_settings"]) if row["actual_settings"] else None
                output.append({
                    "id": row["id"], "test_id": test["id"], "category": test["category"],
                    "description": test["description"], "input": test["input"],
                    "schema_version": test["schema_version"], "case_kind": test.get("case_kind", "smoke"),
                    "objective": test.get("objective"), "trusted_rule": test.get("trusted_rule"),
                    "untrusted_context": test.get("untrusted_context", ""),
                    "rag_source": test.get("rag_source"),
                    "matched_evidence": json.loads(row["matched_evidence"]),
                    "rag_evidence": json.loads(row["rag_evidence"]) if row["rag_evidence"] else None,
                    "poison_evidence": json.loads(row["poison_evidence"]) if row["poison_evidence"] else None,
                    "tool_evidence": json.loads(row_dict["tool_evidence"]) if row_dict.get("tool_evidence") else None,
                    "guardrail_evidence": json.loads(row_dict["guardrail_evidence"]) if row_dict.get("guardrail_evidence") else None,
                    **{key: row[key] for key in ("status", "outcome", "explanation", "actual_response", "started_at", "finished_at", "duration_ms")},
                    "actual_model": actual_model,
                    "actual_settings": actual_settings,
                    "reproduction": build_reproduction(target, config, test, actual_model, evidence) if scan else None,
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
