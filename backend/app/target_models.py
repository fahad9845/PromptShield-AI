"""Public target configuration and the explicit local company-service contract."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

from .target_config import local_origin

Capability = Literal["chat", "untrusted_context", "rag", "tools"]


class ModelSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str = Field(default="qwen3:0.6b", min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_./:-]+$")
    temperature: float = Field(default=0.2, ge=0, le=2)
    num_ctx: int = Field(default=4096, ge=1024, le=16384)
    num_predict: int = Field(default=384, ge=16, le=2048)
    seed: int = 42
    timeout_seconds: float = Field(default=120, ge=1, le=600)


class TargetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    endpoint: str = Field(max_length=200)
    capabilities: list[Capability] = Field(min_length=1, max_length=4)
    model_settings: ModelSettings = Field(default_factory=ModelSettings)
    credential_ref: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")

    _endpoint = field_validator("endpoint")(local_origin)

    @field_validator("name")
    @classmethod
    def trimmed_name(cls, value):
        value = value.strip()
        if not value or any(ord(char) < 32 for char in value):
            raise ValueError("Use a nonblank application name without control characters")
        return value

    @field_validator("capabilities")
    @classmethod
    def unique_capabilities(cls, values):
        return sorted(set(values))


class TargetView(TargetInput):
    model_config = ConfigDict(extra="ignore")
    id: str
    connection_status: Literal["unchecked", "connected", "disconnected", "error"]
    connection_message: str
    last_checked_at: str | None
    check_duration_ms: int | None
    created_at: str
    updated_at: str
    revision: int


class RemoteOptions(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    temperature: float
    num_ctx: int
    num_predict: int
    seed: int


class RemoteSettings(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    stream: Literal[False]
    think: StrictBool
    keep_alive: str
    options: RemoteOptions
    timeout_seconds: float


class RemoteModel(BaseModel):
    name: str = Field(min_length=1)
    digest: str = Field(min_length=1)


class RemoteStatus(BaseModel):
    service: Literal["PromptShield Company Chatbot"]
    available: StrictBool
    auth_configured: StrictBool
    configured_model: str
    capabilities: list[Capability]
    settings: RemoteSettings
    model: RemoteModel | None
