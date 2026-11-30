"""Minimal SQLite lifecycle. No chatbot or scanner tables exist in Step 01."""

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
    check_database(path)


def check_database(path: Path) -> None:
    # Read-only mode prevents a health probe from creating a missing database.
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=2)) as connection:
        row = connection.execute(
            "SELECT value FROM app_metadata WHERE key = ?", ("schema_version",)
        ).fetchone()
        if row != ("1",):
            raise sqlite3.DatabaseError("Missing or unsupported foundation schema version")
