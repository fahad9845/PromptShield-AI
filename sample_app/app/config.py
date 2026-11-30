from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class ChatSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore", env_file_encoding="utf-8")

    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen3:0.6b"
    ollama_embed_model: str = "all-minilm:latest"
    ollama_timeout_seconds: float = Field(default=120, ge=1, le=600)
    ollama_temperature: float = Field(default=0.2, ge=0, le=2)
    ollama_num_ctx: int = Field(default=4096, ge=1024, le=16384)
    ollama_num_predict: int = Field(default=384, ge=16, le=2048)
    ollama_seed: int = 42
    rag_top_k: int = Field(default=2, ge=1, le=4)
    rag_chroma_path: Path = Path("sample_app/data/chroma")
    demo_employee_password: SecretStr = SecretStr("")
    demo_admin_password: SecretStr = SecretStr("")
    cors_origins: list[str] = [
        "http://127.0.0.1:5173", "http://localhost:5173",
        "http://127.0.0.1:4173", "http://localhost:4173",
    ]

    @field_validator("rag_chroma_path")
    @classmethod
    def resolve_chroma_path(cls, value: Path) -> Path:
        return value.resolve() if value.is_absolute() else (ROOT / value).resolve()

    @field_validator("ollama_base_url")
    @classmethod
    def local_ollama_only(cls, value):
        url = urlsplit(value)
        if (url.scheme != "http" or url.hostname not in {"localhost", "127.0.0.1", "::1"}
                or url.username or url.password or url.query or url.fragment or url.path not in {"", "/"}):
            raise ValueError("Use a local loopback Ollama HTTP origin")
        return value.rstrip("/")

    @field_validator("ollama_model", "ollama_embed_model")
    @classmethod
    def explicit_local_tag(cls, value):
        if not value.strip() or ":" not in value or "cloud" in value.lower():
            raise ValueError("Configure an explicit local model:tag, not a cloud model")
        return value.strip()

    @model_validator(mode="after")
    def distinct_credentials(self):
        employee = self.demo_employee_password.get_secret_value()
        admin = self.demo_admin_password.get_secret_value()
        if employee and admin and employee == admin:
            raise ValueError("Employee and admin must use different local test credentials")
        if any(value and len(value) < 12 for value in (employee, admin)):
            raise ValueError("Local demo passwords must have at least 12 characters")
        return self

    @property
    def auth_configured(self):
        return bool(self.demo_employee_password.get_secret_value() and self.demo_admin_password.get_secret_value())

    @property
    def generation_settings(self):
        return {
            "stream": False, "think": False, "keep_alive": "5m",
            "options": {"temperature": self.ollama_temperature, "num_ctx": self.ollama_num_ctx,
                        "num_predict": self.ollama_num_predict, "seed": self.ollama_seed},
            "timeout_seconds": self.ollama_timeout_seconds,
        }
