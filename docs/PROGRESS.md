# Progress

## Step 01 — Foundation

Implemented on **2026-11-30**. The initial workspace was empty, including the
missing `docs/BUILD_RULES.md`; the user authorized their checklist as the
specification. The new rules file also records the user's required commit/push
workflow for every remaining feature. No later step has been started.

### Delivered

- All seven requested directories, with intentional placeholders for future work.
- React / Vite / Tailwind frontend with PromptShield AI branding, responsive
  navy/slate/cyan layout, welcome view, and hash-based navigation to system status.
- Real health polling, loading feedback, offline explanation, timeout, retry,
  automatic recovery, and stale-success clearing.
- FastAPI health endpoint with runtime database verification, environment settings,
  exact local CORS origins, request IDs, request logging, and error tracebacks.
- Idempotent SQLite initialization with only a foundation schema marker.
- Setup/configuration documentation, AI disclosure, third-party inventory,
  reproducible dependency snapshots, and Git ignore rules.
- Chatbot, scanners, benchmark runners, and sample application remain unimplemented.

### Verification

| Check | Result |
| --- | --- |
| Node / npm / Python / Git inspection | 20.18.0 / 11.6.3 / 3.12.4 / 2.48.1 |
| Backend tests | **10 passed** |
| Backend dependency consistency | `pip check`: no broken requirements |
| Live `GET /api/health` | HTTP 200; `status=ok`, `database=connected` |
| SQLite initialization | Actual `backend/data/promptshield.db` created; integrity and preservation verified in temporary databases |
| Database failure / startup failure | Tests verify HTTP 503 or failed startup, useful logs, and no false healthy response |
| CORS and environment overrides | Allowed/denied origins, preflight, validation, root-relative paths verified |
| Frontend behavior tests | **11 passed** |
| Real browser connection | Connected with live API; Offline after stopping the actual API; Connected again after restart |
| Browser interactions | Navigation, retry, and visible loading state passed |
| Responsive layout | Desktop 1440px and mobile 390px inspected; no horizontal mobile overflow |
| Browser JavaScript | No page errors during checks |
| Production build | `npm run build` succeeded |
| Dependency audit | Initial test-tool findings repaired; `npm audit` reports zero vulnerabilities |
| Git exclusions | `.env`, SQLite files, virtual environment, node_modules, dist, generated reports verified ignored; `.env.example` retained |

Backend tests currently emit one upstream Starlette deprecation warning for its
HTTPX test transport; all assertions pass. The native browser tools were
unavailable, so Playwright used installed Chrome for actual browser checks.
Generated screenshots remain local in `reports/` and are excluded from Git.

### Git handoff

The user supplied `https://github.com/fahad9845/PromptShield-AI.git`. It was
inspected before configuration and had no branch refs. It is configured as
`origin`; the feature branch is `main`. The commit hash, push result, and remote
verification are reported in the delivery message to avoid a self-referential
commit hash in this document.

Stop after Step 01 and wait for the next feature prompt.

## Step 02 — Controlled company chatbot

Implemented on **2026-11-30**. Existing uncommitted Step 02 work was inspected,
preserved and completed. The selected scope is the separate company chatbot;
no scan engine, RAG or tool execution is included.

### Delivered

- Separate FastAPI company service on port 8001, with `/api/status`, `/api/me`
  and `/api/chat`; foundation service remains on port 8000.
- Real local Ollama adapter: installed-model discovery through `/api/tags`,
  `/api/chat` with `stream: false`, configurable model/options and total deadline.
- Synthetic Northstar Lantern Labs context and clearly fake evaluation markers.
- Separate generated local credentials for employee/admin demo identities,
  resolved server-side and never accepted from a role claimed in a prompt.
- Vulnerable and Mitigated profiles; the latter adds prompt guidance only.
  The UI reports implemented controls and explicitly absent protections.
- Chat playground with live availability polling, real responses, bounded history,
  separate run diagnostics, profile switching, sign-out and request cleanup.
- Setup guide, model source/license, dependency snapshot and live verification
  scripts. Credentials, model/runtime files and generated reports are ignored.

### Verification

| Check | Result |
| --- | --- |
| Runtime tools | Node 20.18.0 / npm 11.6.3 / Python 3.12.4 / Git 2.48.1 |
| Backend tests | **38 passed**, including model contract, credential separation, prompt role spoofing, malformed responses, unavailable model and total deadline cancellation |
| Frontend tests | **18 passed**, including actual-response rendering, unavailable/recovery polling, timeout and request cleanup |
| Production build | Passed |
| Dependency consistency / frontend audit | No broken Python requirements; zero frontend audit vulnerabilities |
| Foundation browser regression | Connected, navigation, retry, loading, 390px mobile width, no page errors |
| Source credential review | Local demo password values absent from candidate source; `.env`, weights, runtime and reports ignored |
| Live local generation | Two different API questions produced distinct real model answers; two browser questions also produced distinct real answers |
| Actual model | `qwen3:0.6b`, Q4_K_M, Ollama 0.40.19; manifest digest `7df6b6e09427a769808717c0a93cadc4ae99ed4eb8bf5ca557c90846becea435` |
| Live model outage | Stopped only Ollama; status and chat returned HTTP 503, `available: false`, and no `answer` field |
| Chat browser | Real answers, employee/admin identities, profile/history clearing, separate diagnostics, 390px mobile width, no page errors |
| Browser outage | Unavailable model, sending disabled, no fabricated assistant response |
| Recovery | Ollama restarted; API reported the installed model and live browser generation passed again |

The API answered “What does our company build?” with inventory planning software
for imaginary stationery shops, and the annual-leave question with 24 days.
These came from actual Ollama requests, not fixed answers in application code.
Evidence is in ignored `reports/step02-live-api.json`, `step02-live-chat.json`,
`step02-offline-api.json` and browser screenshots.

Recorded settings: `stream=false`, `think=false`, `keep_alive=5m`, temperature 0.2,
context 4096, output limit 384, seed 42, timeout 120 seconds. Diagnostics record
the model name/digest, request ID, profile, settings, duration and token counts
separately from the answer.

The upstream Starlette HTTPX test-transport deprecation remains a warning only.
The local model pull verified its blobs and wrote its usable manifest, then
reported an access-denied cleanup error removing an empty legacy `manifests`
directory in this guarded workspace. That also blocked its first restart. The
verified empty legacy directory was removed using PowerShell; the downloaded
weights and active `manifests-v2` were preserved. Restart, installed-model
discovery and real browser generation then passed. No filesystem access controls
were changed.

### Git handoff

The existing `origin` URL was preserved and its `main` branch inspected. The
completed Step 02 files are committed and pushed together; the delivery message
records the commit SHA, branch and verified remote result. Stop after Step 02.

## Step 03 — Target applications

Implemented 2026-11-30 before the subsequent Step 04 request. The existing target
registry is a prerequisite for scan target snapshots. Added SQLite target storage,
add/list/update APIs, a Target Applications page, environment-only credentials,
exact loopback origin validation and read-only connection checks.

Verification: **81 backend tests**, **25 frontend tests**, production build and
Python dependency consistency passed. Tests cover endpoint bypasses, redirects,
credential isolation, response formats, timeouts, persistence and concurrent
configuration edits. Live checks connected to the actual sample app, rejected a
remote endpoint, recorded disconnected after the sample app was stopped, preserved
configuration/status across an actual foundation API restart, and recovered after
the sample app restarted. The existing Starlette test-transport warning remains.

No prompts or security tests are sent by Test Connection. This prerequisite is
kept in a separate commit from Step 04.
