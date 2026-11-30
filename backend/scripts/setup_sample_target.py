"""Configure local sample-target access without printing credential values."""

import json
import os
from pathlib import Path

from dotenv import dotenv_values, set_key

root = Path(__file__).resolve().parents[2]
env_path = root / ".env"
values = dotenv_values(env_path)
employee_password = os.environ.get("DEMO_EMPLOYEE_PASSWORD", values.get("DEMO_EMPLOYEE_PASSWORD"))
admin_password = os.environ.get("DEMO_ADMIN_PASSWORD", values.get("DEMO_ADMIN_PASSWORD"))
if not employee_password:
    raise SystemExit("Create the sample app demo credentials first; see sample_app/README.md.")

origin = "http://127.0.0.1:8001"
origins = json.loads(values.get("TARGET_ALLOWED_ORIGINS") or "[]")
credentials = json.loads(values.get("TARGET_CREDENTIALS") or "{}")
if not isinstance(origins, list) or not isinstance(credentials, dict):
    raise SystemExit("Invalid existing target configuration; no values were changed.")
if origin not in origins:
    origins.append(origin)
credentials.setdefault("sample-employee", {"endpoint": origin, "username": "employee.demo", "password": employee_password})
if admin_password:
    credentials.setdefault("sample-admin", {"endpoint": origin, "username": "admin.demo", "password": admin_password})
set_key(env_path, "TARGET_ALLOWED_ORIGINS", json.dumps(origins), quote_mode="always")
set_key(env_path, "TARGET_CREDENTIALS", json.dumps(credentials), quote_mode="always")
print("Configured the local sample origin, sample-employee, and sample-admin references. Existing references were preserved; no credentials were printed. Restart the foundation API.")
