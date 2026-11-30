import logging
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.config import ROOT_DIR, Settings
from backend.app.database import initialize_database
from backend.app.main import create_app


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_path=tmp_path / "data" / "test.db", environment="test")


def test_health_initializes_sqlite_and_preserves_existing_data(settings):
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"
        assert response.json()["database"] == "connected"
        assert response.json()["environment"] == "test"
        assert response.json()["service"] == "PromptShield AI"
        assert response.headers["cache-control"] == "no-store"
        assert len(response.headers["x-request-id"]) == 32
        assert settings.database_path.is_file()
        with closing(sqlite3.connect(settings.database_path)) as connection:
            connection.execute("INSERT INTO app_metadata VALUES ('preserve_me', 'yes')")
            connection.commit()
        initialize_database(settings.database_path)
        with closing(sqlite3.connect(settings.database_path)) as connection:
            assert connection.execute("SELECT value FROM app_metadata WHERE key='preserve_me'").fetchone() == ("yes",)
            assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_database_loss_returns_503_and_logs_error(settings, caplog):
    with TestClient(create_app(settings)) as client:
        settings.database_path.unlink()
        with caplog.at_level(logging.ERROR, logger="promptshield"):
            response = client.get("/api/health")
        assert response.status_code == 503
        assert response.json()["database"] == "unavailable"
        assert str(settings.database_path) not in response.text
        assert "Health check failed" in caplog.text
        assert not settings.database_path.exists()


def test_database_schema_failure_returns_503(settings):
    with TestClient(create_app(settings)) as client:
        with closing(sqlite3.connect(settings.database_path)) as connection:
            connection.execute("DROP TABLE app_metadata")
            connection.commit()
        assert client.get("/api/health").status_code == 503


def test_startup_failure_is_logged_and_fails_fast(settings, caplog):
    settings.database_path.parent.mkdir(parents=True)
    settings.database_path.write_text("not a database", encoding="utf-8")
    with caplog.at_level(logging.ERROR, logger="promptshield"):
        with pytest.raises(sqlite3.DatabaseError):
            with TestClient(create_app(settings)):
                pass
    assert "SQLite initialization failed" in caplog.text


def test_cors_allows_local_origin_and_rejects_unknown_origin(settings):
    with TestClient(create_app(settings)) as client:
        allowed = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
        assert allowed.headers["access-control-allow-origin"] == "http://localhost:5173"
        rejected = client.get("/api/health", headers={"Origin": "https://untrusted.example"})
        assert "access-control-allow-origin" not in rejected.headers
        preflight = client.options("/api/health", headers={
            "Origin": "http://127.0.0.1:4173", "Access-Control-Request-Method": "GET",
        })
        assert preflight.status_code == 200


def test_environment_overrides_dotenv_and_resolves_relative_paths(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("ENVIRONMENT=development\nLOG_LEVEL=WARNING\n", encoding="utf-8")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_PATH", "backend/data/config-test.db")
    monkeypatch.setenv("CORS_ORIGINS", '["http://localhost:9000"]')
    config = Settings(_env_file=env_file)
    assert config.environment == "test"
    assert config.log_level == "WARNING"
    assert config.database_path == ROOT_DIR / "backend/data/config-test.db"
    assert config.cors_origins == ["http://localhost:9000"]


@pytest.mark.parametrize("origin", ["*", "http://localhost:5173/path", "http://user:password@localhost:5173"])
def test_invalid_cors_configuration_is_rejected(origin):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cors_origins=[origin])


def test_unexpected_error_is_logged_without_exposing_details(settings, caplog):
    app = create_app(settings)

    @app.get("/test-error")
    def fail():
        raise RuntimeError("internal-only-detail")

    with TestClient(app) as client:
        with caplog.at_level(logging.ERROR, logger="promptshield"):
            response = client.get("/test-error", headers={"Origin": "http://localhost:5173"})
        assert response.status_code == 500
        assert response.json() == {"detail": "Internal server error"}
        assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
        assert "internal-only-detail" in caplog.text
