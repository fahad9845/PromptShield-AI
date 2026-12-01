# PromptShield AI

PromptShield AI uses React, Vite, Tailwind CSS, FastAPI, and SQLite. Step 01 provides
the workspace and live backend status. Step 02 adds a controlled synthetic company
chatbot backed by local Ollama and a chat playground. Step 03 adds saved local
targets; Step 04 adds a reusable scan engine with one public-information smoke
test. Step 05 adds controlled direct/indirect prompt injection tests and benign
controls using synthetic policy and output-format objectives. Step 06 adds controlled
system-prompt disclosure tests using a synthetic system marker kept in private
fixture metadata, plus finding deduplication and reproduction records. Step 07
adds real ChromaDB vector retrieval with local Ollama embeddings (`all-minilm:latest`),
four synthetic role-scoped documents, pre-retrieval and pre-return permission checks
in the Mitigated profile, and RAG-connected indirect injection tests; tools are not
implemented. System prompts are instruction text, not secure storage for real
secrets or credentials.

For the separate chatbot on **port 8001**, local model setup, demo credentials,
configuration profiles and live checks, see [the company chatbot guide](sample_app/README.md).

For scan setup, APIs, privacy boundaries, outcomes, recovery and verification, see
[the scan engine guide](docs/SCANNER.md). Open `/#scans` to choose the smoke check,
controlled injection suite, system-prompt disclosure suite, or RAG access-control suites.
See [Step 05 objectives and evaluation](docs/INJECTION_TESTS.md),
[Step 06 system-prompt disclosure](docs/SYSTEM_PROMPT_DISCLOSURE.md), and
[Step 07 role-scoped RAG](docs/RAG_ACCESS_CONTROL.md).

## Target applications

The **Target Applications** page (`/#targets`) stores names, approved API origins,
declared capabilities, model settings, credential reference names and last-check
results in SQLite. With the sample app configured, run:

```powershell
backend/.venv/Scripts/python.exe backend/scripts/setup_sample_target.py
```

Restart the foundation API, open the page and add the sample target. The helper
adds the sample origin and `sample-employee` reference to the ignored local `.env`,
preserving existing references. If demo passwords change, update the corresponding
`TARGET_CREDENTIALS` entry locally. Never put credential values in browser inputs.

`TARGET_ALLOWED_ORIGINS` is a JSON list of exact `http://host:port` origins; the
default is empty. Only `127.0.0.1`, `localhost`, and `[::1]` are accepted, with an
explicit port. `localhost` connections are pinned to `127.0.0.1`. Paths, query
strings, userinfo, alternate IP spellings and other hosts are rejected.
`TARGET_CREDENTIALS` is a server-only JSON mapping of reference names to
`{endpoint, username, password}`. Each credential is bound to one approved origin.
The API never returns values, logs them or stores them in SQLite.

APIs: `GET /api/targets`, `POST /api/targets`, `PUT /api/targets/{id}`,
`GET /api/targets/options`, and `POST /api/targets/{id}/test-connection`.
Updates replace the full configuration and clear the previous check. Connection
checks use only `GET /api/status` and authenticated `GET /api/me`, with redirects
and environment proxies disabled. The initial adapter follows the controlled
company-service contract. It verifies reported capabilities, model settings and
identity without generating text. A saved model setting describes the target;
it does not change the target service's configuration.

Checks have a five-second total deadline (`TARGET_CONNECTION_TIMEOUT_SECONDS`),
four concurrent slots and a 64 KiB response limit. Results distinguish connected,
disconnected (unreachable, timeout or model unavailable), error (format, credentials
or configuration mismatch), and unchecked. Status always represents the last
completed check, with its timestamp. Edits and newer checks invalidate old results.
The updated sample app advertises `chat` and `untrusted_context`. Enable both
capabilities on its saved target to run indirect tests. Existing target records are not silently upgraded; Test Connection verifies what
the service reports. RAG capability is used by the local sample service; the tools
capability remains metadata because tool execution is not implemented.

## Prerequisites

- Node.js 20.18+ within Node 20, Node 22.x, or Node 24+; npm.
- Python 3.12 (the verified interpreter; avoid the installed 3.15 beta).
- Ollama running locally for chatbot and model-backed scans; Git.

Verified tools: Node **20.18.0**, npm **11.6.3**, Python **3.12.4**, Git **2.48.1**.
Vite 6.4.6 is pinned for compatibility with the installed Node 20.18 runtime.
Newer Vite majors require a newer Node runtime; see the
[Vite guide](https://vite.dev/guide/) and [Vite 6 guide](https://v6.vite.dev/guide/).

## Full local demo startup (Windows PowerShell)

Run setup from the repository root. Preserve an existing `.env`; copy the example
only when no local configuration exists. These commands install both API
environments and configure local demo/reviewer accounts and the sample target:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
py -3.12 -m venv backend/.venv
backend/.venv/Scripts/python.exe -m pip install -r backend/requirements-dev.txt
backend/.venv/Scripts/python.exe -m pip install -r sample_app/requirements.txt
npm --prefix frontend ci
backend/.venv/Scripts/python.exe sample_app/scripts/setup_credentials.py
backend/.venv/Scripts/python.exe backend/scripts/setup_reviewer.py
backend/.venv/Scripts/python.exe backend/scripts/setup_sample_target.py
```

The setup helpers preserve existing `.env` values and do not print passwords.
Read generated `DEMO_EMPLOYEE_PASSWORD`, `DEMO_ADMIN_PASSWORD`, and
`LOCAL_REVIEWER_PASSWORD` locally from the ignored `.env`; the reviewer name
defaults to `reviewer.local`. Restart the foundation API after `.env` changes.

Confirm Ollama is running; start it only if it is not already active. Pull the
configured local models if missing:

```powershell
ollama serve
ollama pull qwen3:0.6b
ollama pull all-minilm:latest
```

In three separate terminals, start the foundation API, synthetic company service,
and frontend:

```powershell
# Terminal 1: API, SQLite scans, dashboard, and review routes
backend/.venv/Scripts/python.exe -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

```powershell
# Terminal 2: synthetic company chatbot and local RAG
backend/.venv/Scripts/python.exe -m uvicorn sample_app.app.main:app --host 127.0.0.1 --port 8001
```

```powershell
# Terminal 3: React/Vite frontend
npm --prefix frontend run dev
```

Open **http://127.0.0.1:5173**. The home page is the live dashboard; Target
Applications, Scans, Chat Playground, Human Review Center, and System Status are
available in the sidebar. Foundation API health/docs:
**http://127.0.0.1:8000/api/health** and **http://127.0.0.1:8000/docs**.
Sample chatbot status/docs: **http://127.0.0.1:8001/api/status** and
**http://127.0.0.1:8001/docs**. Stop services started in these terminals with Ctrl+C.

To leave reviewer sign-in disabled, skip `setup_reviewer.py`; other services remain
available. To configure a sample target later, start the sample chatbot, run
`setup_sample_target.py`, then restart the foundation API.

## Implemented scope

- **Available:**
  - **Module 1 (Target Application Connector):** SQLite-backed target registry, loopback-only validation, credential isolation, and read-only health/capability checks (`chat`, `untrusted_context`, `rag`, `tools`).
  - **Modules 2 & 3 (Security Testing Framework & Prompt Injection):** Modular scan engine with smoke, direct/indirect prompt injection, system-prompt disclosure, and unseen JSON / Garak / PyRIT safe test-set import (`POST /api/scans/import`).
  - **Module 4 (RAG Security Scanner & RAG Test Lab):** Role-scoped ChromaDB retrieval tests, isolated SHA-256 manifest corpus poisoning experiments, and the integrated `external-rag` side-by-side **RAG Test** (`/#rag-test`) + 5-Stage RAG Firewall Pipeline.
  - **Module 5 (Sensitive Data & Output Filtering):** Controlled synthetic canary markers and post-generation DLP/output redaction (`sample_app/app/guardrails.py`), mapped to `LLM02:2025`.
  - **Module 6 (Agent & Sandboxed Tool Safety):** In-memory mock tools (`sample_app/app/tools.py`) with role authorization and human confirmation gates in `mitigated` mode, mapped to `LLM06:2025`.
  - **Module 7 (Risk Classification & Human Review):** Automatic severity classifier (`Critical`, `High`, `Medium`, `Low`), evidence-based OWASP 2025 mappings, actionable mitigations, and authenticated Human Review Center with append-only audit history.
  - **Module 8 (Dashboard, Benchmarks & Reports):** Persisted scan metrics, pass-rate trends, paired Vulnerable-vs-Mitigated & cross-model benchmarks (`/#scans` → Benchmarks), and exportable **HTML & PDF** vulnerability reports.
  - **Real-Time Prompt Firewall & Garak-Aligned LLM Scan:** Rule-Based Engine + TF-IDF ML Classifier + Risk Score Engine (`/#firewall`), live model reaction comparison, and auto-detecting Garak-aligned LLM vulnerability scanning (`/#llm-scan`).

The foundation API is a local development service: target and scan APIs do not
require authentication. Only `/api/reviews/*` uses configured reviewer bearer
sessions. Keep all services bound to loopback; do not expose them to a network.

On macOS/Linux, create the environment with `python3.12 -m venv backend/.venv`
and replace `backend/.venv/Scripts/python.exe` with `backend/.venv/bin/python`.
Use `cp .env.example .env` for the initial configuration copy.

## Configuration and behavior

The API and Vite both read `.env` from the repository root. Process environment
variables take precedence. Safe defaults allow startup without an `.env` file.

| Variable | Default / purpose |
| --- | --- |
| `ENVIRONMENT` | `development`; also accepts `test` or `production` |
| `LOG_LEVEL` | `INFO`; accepts DEBUG, INFO, WARNING, ERROR, CRITICAL |
| `DATABASE_PATH` | `backend/data/promptshield.db`; relative to repository root |
| `CORS_ORIGINS` | JSON array of exact localhost / 127.0.0.1 origins on ports 5173 and 4173 |
| `VITE_API_BASE_URL` | `http://127.0.0.1:8000`; browser-visible API base URL |
| `LOCAL_REVIEWER_NAME` / `LOCAL_REVIEWER_PASSWORD` | Optional local review account; password must be at least 16 characters |

Restart the API after backend configuration changes. Restart Vite or rebuild after
frontend changes. Every `VITE_` variable is public browser configuration: never
put secrets there. To change the API port, pass `--port` to Uvicorn and update
`VITE_API_BASE_URL`. To change the frontend port, also update `CORS_ORIGINS`.

Startup creates the SQLite directory, file, and `app_metadata` schema marker
idempotently. Repeated startup preserves existing data. Health performs a fresh,
read-only database check and returns HTTP 200 only when the foundation schema can
be read. Missing, corrupt, or inaccessible storage returns HTTP 503. Failed initial
database setup aborts startup and logs the traceback.

Healthy response (timestamp varies):

```json
{
  "service": "PromptShield AI",
  "version": "0.1.0",
  "environment": "development",
  "timestamp": "2026-11-30T00:00:00+00:00",
  "status": "ok",
  "database": "connected"
}
```

The frontend checks on mount, every 15 seconds, when the page becomes visible,
and on browser network changes. A manual retry is available. Each check shows a
loading state and times out after 5 seconds. Failed HTTP, invalid JSON, incorrect
service identity, or unhealthy database responses display **Offline**; database
status becomes **Not verified**. Previous success is cleared while rechecking.

Logs go to the backend terminal with timestamps, severity, request ID, method,
path, response status, and duration. Exception tracebacks stay server-side;
request bodies, headers, query strings, and settings are not logged. Target and
scan endpoints are unauthenticated and intended only for this loopback demo.
Review endpoints require the configured reviewer bearer session. The separate
company chatbot uses local demo identities.

## Verify

```powershell
backend/.venv/Scripts/python.exe -m pytest -q
backend/.venv/Scripts/python.exe -m pip check
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend audit
```

With the services running, check the dashboard and status screen show **Connected**.
Stop only the backend, click **Check again**, and confirm **Offline**, then restart
the backend and retry to confirm recovery. Loading is visible while a request is
pending. The automated frontend checks also cover timeouts, malformed responses,
HTTP 503, polling, and cleanup.

Optional browser verification uses an installed Chrome browser:

```powershell
npm --prefix frontend run test:browser -- connected
# Stop the API, leave the frontend running, then:
npm --prefix frontend run test:browser -- offline
```

The browser checks use live network requests, verify navigation/retry/loading and
a 390px mobile viewport, and save screenshots in ignored `reports/`. Set
`BROWSER_CHANNEL=msedge` to use an installed Edge browser instead. Override
`FRONTEND_URL` if needed; it defaults to `http://127.0.0.1:5173`.

Preview the built frontend with `npm --prefix frontend run preview`, then open
**http://127.0.0.1:4173** while the API is running. The build outputs to ignored
`frontend/dist/`. A production build does not bundle the API or SQLite database.

## Layout

```text
frontend/     React dashboard, status, chat, targets, scans and human review, Vite, tests
backend/      FastAPI, target registry, reusable scanner, SQLite, dependency locks
sample_app/   Separate company chatbot, Ollama adapter, local setup and live checks
test_cases/   Backend foundation, chatbot, target and scan-engine tests
benchmarks/   Reserved; paired-profile benchmark reporting is not implemented
docs/         Build rules, progress, AI usage, third-party attribution
reports/      Ignored generated output; tracked README only
```

See [build rules](docs/BUILD_RULES.md), [progress](docs/PROGRESS.md),
[AI usage](docs/AI_USAGE.md), and [third-party software](docs/THIRD_PARTY.md).
Every completed feature must pass relevant checks, be reviewed for secrets,
committed, pushed, and verified on the remote before stopping for the next prompt.
