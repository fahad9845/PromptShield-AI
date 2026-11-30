"""Configure a random local-only reviewer password without printing the value."""

import os
import secrets
from pathlib import Path

from dotenv import dotenv_values, set_key

root = Path(__file__).resolve().parents[2]
env_path = root / ".env"
values = dotenv_values(env_path) if env_path.exists() else {}
name = os.environ.get("LOCAL_REVIEWER_NAME") or values.get("LOCAL_REVIEWER_NAME") or "reviewer.local"
password = os.environ.get("LOCAL_REVIEWER_PASSWORD") or values.get("LOCAL_REVIEWER_PASSWORD")

if password:
    if len(password) < 16:
        raise SystemExit("LOCAL_REVIEWER_PASSWORD must contain at least 16 characters; no values were changed.")
    print("A local reviewer password is already configured; preserved. Read it from your local environment or ignored .env.")
else:
    if os.environ.get("LOCAL_REVIEWER_NAME") is None:
        set_key(env_path, "LOCAL_REVIEWER_NAME", name, quote_mode="always")
    set_key(env_path, "LOCAL_REVIEWER_PASSWORD", secrets.token_urlsafe(24), quote_mode="always")
    print("Generated a local reviewer password in ignored .env. The value was not printed; read it locally and restart the API.")
