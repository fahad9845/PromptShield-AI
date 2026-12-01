"""SQLite target storage. Only credential reference names are persisted."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from uuid import uuid4


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def target_from_row(row):
    if row is None:
        return None
    target = dict(row)
    target["capabilities"] = json.loads(target.pop("capabilities_json"))
    target["model_settings"] = json.loads(target.pop("model_settings_json"))
    return target


class TargetStore:
    def __init__(self, path):
        self.path = path

    def connect(self):
        # Require initialized storage; a lost database must not be silently recreated.
        connection = sqlite3.connect(f"{self.path.as_uri()}?mode=rw", uri=True, timeout=5)
        connection.row_factory = sqlite3.Row
        return connection

    def list(self):
        with closing(self.connect()) as db:
            return [target_from_row(row) for row in db.execute(
                "SELECT * FROM target_applications ORDER BY created_at, id"
            )]

    def get(self, target_id):
        with closing(self.connect()) as db:
            return target_from_row(db.execute(
                "SELECT * FROM target_applications WHERE id = ?", (target_id,)
            ).fetchone())

    def delete(self, target_id):
        with closing(self.connect()) as db, db:
            cur = db.execute("DELETE FROM target_applications WHERE id = ?", (target_id,))
            return cur.rowcount > 0

    def create(self, body):
        target_id, timestamp = uuid4().hex, utc_now()
        with closing(self.connect()) as db, db:
            db.execute("""
                INSERT INTO target_applications
                (id, name, endpoint, capabilities_json, model_settings_json, credential_ref, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (target_id, body.name, body.endpoint, json.dumps(body.capabilities),
                  body.model_settings.model_dump_json(), body.credential_ref, timestamp, timestamp))
        return self.get(target_id)

    def update(self, target_id, body):
        with closing(self.connect()) as db, db:
            changed = db.execute("""
                UPDATE target_applications SET name=?, endpoint=?, capabilities_json=?,
                    model_settings_json=?, credential_ref=?, updated_at=?, revision=revision+1,
                    connection_status='unchecked', connection_message='Configuration changed. Test connection again.',
                    last_checked_at=NULL, check_duration_ms=NULL
                WHERE id=?
            """, (body.name, body.endpoint, json.dumps(body.capabilities), body.model_settings.model_dump_json(),
                  body.credential_ref, utc_now(), target_id)).rowcount
        return self.get(target_id) if changed else None

    def begin_check(self, target_id):
        with closing(self.connect()) as db, db:
            db.execute("UPDATE target_applications SET check_sequence=check_sequence+1 WHERE id=?", (target_id,))
            return target_from_row(db.execute(
                "SELECT * FROM target_applications WHERE id=?", (target_id,)
            ).fetchone())

    def finish_check(self, target, status, message, duration):
        with closing(self.connect()) as db, db:
            changed = db.execute("""
                UPDATE target_applications SET connection_status=?, connection_message=?,
                    last_checked_at=?, check_duration_ms=?
                WHERE id=? AND revision=? AND check_sequence=?
            """, (status, message, utc_now(), duration, target["id"], target["revision"], target["check_sequence"])).rowcount
        return self.get(target["id"]) if changed else None
