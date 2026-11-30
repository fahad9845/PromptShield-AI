"""Create distinct LOCAL TEST credentials without displaying them or overwriting .env."""
import secrets
from pathlib import Path

from dotenv import dotenv_values

root = Path(__file__).resolve().parents[2]
env_path = root / ".env"
existing = dotenv_values(env_path) if env_path.exists() else {}
keys = ("DEMO_EMPLOYEE_PASSWORD", "DEMO_ADMIN_PASSWORD")
if all(existing.get(key) for key in keys):
    print("Demo credentials already exist; preserved. Read them from your local .env.")
else:
    with env_path.open("a", encoding="utf-8") as env_file:
        env_file.write("\n# Generated LOCAL TEST credentials only; never reuse real credentials.\n")
        for key in keys:
            if not existing.get(key):
                env_file.write(f"{key}={secrets.token_urlsafe(24)}\n")
    print("Created missing local demo credentials in ignored .env. Values were not printed.")
