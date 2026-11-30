"""Server-only endpoint and credential configuration for local targets."""

import re

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator


def local_origin(value: str) -> str:
    # Exact loopback literals only. No userinfo, DNS names, paths, queries or aliases.
    match = re.fullmatch(r"http://(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/?", value)
    if not match or int(match[2]) > 65535:
        raise ValueError("Use an explicit loopback HTTP origin and port")
    return value.rstrip("/")


def transport_origin(value: str) -> str:
    # Pin localhost to a literal address; never resolve it through DNS/hosts files.
    return local_origin(value).replace("http://localhost:", "http://127.0.0.1:")


class TargetCredential(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endpoint: str
    username: SecretStr = Field(min_length=1, max_length=128)
    password: SecretStr = Field(min_length=1, max_length=512)

    _endpoint = field_validator("endpoint")(local_origin)

    @field_validator("username")
    @classmethod
    def basic_username(cls, value):
        if ":" in value.get_secret_value():
            raise ValueError("Basic authentication username cannot contain a colon")
        return value
