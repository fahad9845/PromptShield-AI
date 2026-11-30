"""Idempotent foundation and target-application SQLite schema."""

import sqlite3
from contextlib import closing
from pathlib import Path


def initialize_database(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=5)) as connection:
        with connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS app_metadata "
                "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT OR IGNORE INTO app_metadata (key, value) VALUES (?, ?)",
                ("schema_version", "1"),
            )
            connection.execute("""
                CREATE TABLE IF NOT EXISTS target_applications (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL,
                    model_settings_json TEXT NOT NULL,
                    credential_ref TEXT NOT NULL,
                    connection_status TEXT NOT NULL DEFAULT 'unchecked'
                        CHECK (connection_status IN ('unchecked', 'connected', 'disconnected', 'error')),
                    connection_message TEXT NOT NULL DEFAULT 'Connection has not been checked.',
                    last_checked_at TEXT,
                    check_duration_ms INTEGER,
                    revision INTEGER NOT NULL DEFAULT 1,
                    check_sequence INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            connection.execute(
                "INSERT OR IGNORE INTO app_metadata (key, value) VALUES (?, ?)",
                ("target_schema_version", "1"),
            )
    check_database(path)


def check_database(path: Path) -> None:
    # Read-only mode prevents a health probe from creating a missing database.
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=2)) as connection:
        row = connection.execute(
            "SELECT value FROM app_metadata WHERE key = ?", ("schema_version",)
        ).fetchone()
        if row != ("1",):
            raise sqlite3.DatabaseError("Missing or unsupported foundation schema version")
