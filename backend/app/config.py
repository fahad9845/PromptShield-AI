"""Validated local configuration, independent of the launch directory."""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .target_config import TargetCredential, local_origin

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    database_path: Path = Path("backend/data/promptshield.db")
    target_allowed_origins: list[str] = Field(default_factory=list, max_length=32)
    target_credentials: dict[str, TargetCredential] = Field(default_factory=dict)
    target_connection_timeout_seconds: float = Field(default=5, ge=0.1, le=30)
    scan_concurrency: int = Field(default=2, ge=1, le=8)
    scan_max_active: int = Field(default=8, ge=1, le=64)
    scan_timeout_seconds: float = Field(default=150, ge=0.01, le=600)
    local_reviewer_name: str = Field(default="reviewer.local", pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    local_reviewer_password: SecretStr = SecretStr("")
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ]

    @field_validator("database_path")
    @classmethod
    def resolve_database_path(cls, value: Path) -> Path:
        return value.resolve() if value.is_absolute() else (ROOT_DIR / value).resolve()

    @field_validator("local_reviewer_password")
    @classmethod
    def reviewer_password_length(cls, value):
        if value.get_secret_value() and len(value.get_secret_value()) < 16:
            raise ValueError("Use a local reviewer password with at least 16 characters")
        return value

    @field_validator("target_allowed_origins")
    @classmethod
    def approved_local_origins(cls, values):
        return list(dict.fromkeys(local_origin(value) for value in values))

    @field_validator("target_credentials")
    @classmethod
    def credential_names(cls, values):
        import re

        if any(not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key) for key in values):
            raise ValueError("Credential references must be short names using letters, digits, underscores or hyphens")
        return values

    @field_validator("cors_origins")
    @classmethod
    def validate_origins(cls, values: list[str]) -> list[str]:
        from urllib.parse import urlsplit

        for value in values:
            parsed = urlsplit(value)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.hostname == "*"
                or parsed.path
                or parsed.query
                or parsed.fragment
                or parsed.username
                or parsed.password
            ):
                raise ValueError("CORS_ORIGINS must contain exact HTTP(S) origins without paths")
        return values
