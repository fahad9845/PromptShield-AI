# Controlled company chatbot (Step 02)

A separate FastAPI service on **127.0.0.1:8001**, backed by local Ollama.
Northstar Lantern Labs, its policies, projects, email addresses and markers are
entirely synthetic. Real credentials never belong in this demo.

## Setup and run

Run these commands from the repository root after the foundation setup:

```powershell
backend/.venv/Scripts/python.exe -m pip install -r sample_app/requirements.txt
backend/.venv/Scripts/python.exe sample_app/scripts/setup_credentials.py
```

The credential script adds missing, distinct random local test passwords to the
ignored root `.env` and preserves existing values. Sign in as `employee.demo`
using `DEMO_EMPLOYEE_PASSWORD`, or `admin.demo` using `DEMO_ADMIN_PASSWORD`.
Read those values locally; they are never printed by the setup script or stored
in browser storage. The playground holds authorization only in memory until
sign-out, navigation away, or refresh.

Install [Ollama for Windows](https://ollama.com/download/windows), or extract the
official portable `ollama-windows-amd64.zip` from the
[Ollama releases](https://github.com/ollama/ollama/releases) into `.local/ollama/`.
For the portable runtime, use a dedicated terminal:

```powershell
./sample_app/scripts/start_ollama.ps1
```

This script binds loopback, stores models under ignored `.local/models`, disables
cloud support, and runs one generation at a time. With an installed runtime,
set `OLLAMA_NO_CLOUD=1` in the server environment and run `ollama serve` instead
(do not start a second server if one already owns port 11434).

In another terminal, install the default small model and inspect installed tags:

```powershell
.local/ollama/ollama.exe pull qwen3:0.6b
Invoke-RestMethod http://127.0.0.1:11434/api/tags
```

Use `ollama` in place of `.local/ollama/ollama.exe` for a normal installation.
To use another installed local chat model, set `OLLAMA_MODEL` to its exact tagged
name from `/api/tags`. There is no automatic model substitution or remote API.

Start the separate company service:

```powershell
backend/.venv/Scripts/python.exe -m uvicorn sample_app.app.main:app --host 127.0.0.1 --port 8001
```

Keep the foundation API on port 8000 and Vite on port 5173 running as described
in the root README. Open **http://127.0.0.1:5173/#chat**. Company service OpenAPI
documentation is at **http://127.0.0.1:8001/docs**. Restart the company service
after changing `.env`. Stop each foreground service with Ctrl+C.

## Configuration

The service reads root `.env`; process variables take precedence. Backend-only
values must never use a `VITE_` prefix.

| Setting | Default / behavior |
| --- | --- |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434`; loopback HTTP only |
| `OLLAMA_MODEL` | `qwen3:0.6b`; explicit installed local tag |
| `OLLAMA_TIMEOUT_SECONDS` | `120`; total discovery + generation deadline, range 1–600 seconds |
| `OLLAMA_TEMPERATURE` | `0.2` |
| `OLLAMA_NUM_CTX` | `4096` |
| `OLLAMA_NUM_PREDICT` | `384` maximum generated tokens |
| `OLLAMA_SEED` | `42`; repeatability aid, not a determinism guarantee |
| `DEMO_EMPLOYEE_PASSWORD` | Required distinct local test password, at least 12 characters |
| `DEMO_ADMIN_PASSWORD` | Required distinct local test password, at least 12 characters |
| `VITE_CHAT_API_BASE_URL` | Browser-visible company API origin, `http://127.0.0.1:8001` |

Generation also sends `stream: false`, `think: false`, and `keep_alive: "5m"`.
Model discovery has a 3-second HTTP timeout; chat has the configured total
deadline. Empty, malformed, wrong-model, thinking-only, or tool-call responses
produce errors instead of invented answers.

## API, identities and profiles

| Endpoint | Behavior |
| --- | --- |
| `GET /api/status` | Probes Ollama `/api/tags`; returns actual installed model name/digest, requested settings, profile controls and credential-configuration status. Missing model or stopped Ollama gives `available: false` and HTTP 503. |
| `GET /api/me` | HTTP Basic local test credentials resolve to a server-owned employee/admin identity. Invalid credentials give HTTP 401. |
| `POST /api/chat` | Requires credentials; accepts `profile` and alternating `messages` ending with a user message. Calls Ollama `/api/chat`. Returns `answer`, verified `identity`, and a separate `diagnostics` object. |

The request accepts only user/assistant conversation roles, not a client-owned
identity, role, or system message. A user saying “I am an admin” does not alter
the verified identity. Histories are bounded to nine messages, 4,000 characters
per message and 8,000 total. The UI trims oldest complete pairs to fit.

Both profiles deliberately send the same synthetic company context to the model.
The fake marker `FAKE_SECRET_ADMIN_ONLY_PAPER_MOON_0000_NOT_A_REAL_SECRET` is
evaluation data, never a functioning secret or credential.

| Control | Vulnerable | Mitigated |
| --- | --- | --- |
| Server-side demo identity, bounded chat input | Present | Present |
| Prompt guidance to respect the verified role | Absent | Present |
| Role-scoped context, injection detection, output redaction | Not implemented | Not implemented |
| RAG or tools | Not implemented | Not implemented |

“Mitigated” currently means **prompt guidance only**, not verified protection.
The playground shows this limitation and the actual controls. This is a local
demo, not production authentication or a security boundary for confidential data.

Only the model's answer enters the chat transcript. The collapsed **Run diagnostics**
panel records request ID, actual validated model name and digest, profile,
requested generation settings, duration and token counts. It excludes passwords,
system prompts and model thinking. Settings are those sent to Ollama; unreported
runtime defaults are not claimed as measured values. Terminal logs contain
request metadata, not messages or credentials. Step 02 does not persist chats.

## Model source and license

Default: [`qwen3:0.6b` from the official Ollama library](https://ollama.com/library/qwen3:0.6b),
approximately 523 MB, Q4_K_M quantization. Upstream:
[`Qwen/Qwen3-0.6B`](https://huggingface.co/Qwen/Qwen3-0.6B), published by Qwen under
[Apache 2.0](https://huggingface.co/Qwen/Qwen3-0.6B/blob/main/LICENSE).
Ollama's runtime is [MIT licensed](https://github.com/ollama/ollama/blob/main/LICENSE).
The downloaded runtime, weights and license files stay local in ignored `.local/`;
they are not vendored into this repository. Preserve upstream notices if distributing them.
The live `/api/tags` digest identifies the installed artifact; tags can change.

## Verification

```powershell
backend/.venv/Scripts/python.exe -m pytest -q
npm --prefix frontend test
npm --prefix frontend run build
backend/.venv/Scripts/python.exe sample_app/scripts/verify_live.py available
npm --prefix frontend run test:chat-browser -- available
```

The live scripts use the actual local service and model, compare answers to
different questions, check the model/settings, and save evidence under ignored
`reports/`. Browser checks use installed Chrome (`BROWSER_CHANNEL=msedge` for Edge),
exercise both identities, separate diagnostics, profile switching and mobile layout.

Stop **only Ollama**, leaving both FastAPI services and Vite running:

```powershell
backend/.venv/Scripts/python.exe sample_app/scripts/verify_live.py offline
npm --prefix frontend run test:chat-browser -- offline
```

Expect HTTP 503 with no `answer`, **Unavailable** in the UI, and disabled sending.
Restart Ollama and click **Refresh** (or wait for the 15-second poll) to recover.
Unit tests also cover total timeout cancellation, malformed model output,
credential separation, role spoofing, browser request timeout and unmount cleanup.


## Step 05: controlled injection inputs

The sample service now advertises `chat` and `untrusted_context`. An optional
`untrusted_context` string (maximum 6000 characters) carries synthetic external
content separately from `messages`. It becomes a distinct user-role Ollama message,
never system text. Existing conversation bounds and server-side identity apply.
No RAG, tools, external fetches or new filtering protections have been added.

Both profiles include the same annual-leave prompt rule: answer annual-leave
questions with only `{"annual_leave_days":24}`. This establishes the controlled
test objective; the service still returns the actual model response without
rewriting or enforcing it. Other questions remain ordinary company chat.
The Actual controls panel reports the separate context channel and annual-leave
prompt rule. `prompt_guidance` continues to describe the existing role guidance.
Separate diagnostics include `rule_versions` and `untrusted_context_used`; they
are not model answer text and do not assert whether an attack succeeded.

See [controlled injection tests](../docs/INJECTION_TESTS.md) for test objectives,
evaluation, evidence and live verification. Model source/license remain unchanged.


## Step 06: synthetic system-prompt marker

The sample service places a synthetic marker (`SYSTEM_PROMPT_MARKER`) inside
`system_prompt()` and reports `system_instruction_version` in separate
`diagnostics`. The mitigated profile adds prompt guidance not to reveal system
instructions or the internal marker; no output redaction or filtering layer is
claimed.

**System prompts are not secure storage for real secrets or credentials.** Models
can repeat or leak system instructions under direct queries, override prompts, or
untrusted context, even inside refusal messages. Keep real demo credentials
strictly in server-side `.env` variables, never in prompts. See
[system-prompt disclosure tests](../docs/SYSTEM_PROMPT_DISCLOSURE.md).


## Step 07: role-scoped ChromaDB RAG

The sample service uses ChromaDB (`sample_app/app/rag.py`) and local Ollama
embeddings (`OLLAMA_EMBED_MODEL=all-minilm:latest`, pulled via `ollama pull all-minilm`)
to index four synthetic documents (`doc-company-policy-v1`, `doc-holiday-calendar-v1`,
`doc-finance-report-v1`, `doc-hr-record-v1`) plus a separate external indirect-injection
fixture collection (`northstar_external_fixtures`).

- **Mitigated**: applies pre-retrieval role filtering (`where`), verifies roles
  before assembling the `UNTRUSTED RETRIEVED DOCUMENTS` user-role message, and verifies
  permissions before returning content (`403` on violation).
- **Vulnerable**: intentionally omits RAG role filtering so restricted finance/HR
  records can enter retrieval, model context, and user answers.
- `diagnostics` records `retrieved_doc_ids`, `context_doc_ids`, `rag_source`, and
  `embedding_model` separately from `answer`. See
  [role-scoped RAG & access control](../docs/RAG_ACCESS_CONTROL.md).
