# Reusable scan engine — Step 04

Open **http://127.0.0.1:5173/#scans** with the foundation API, sample app and Ollama
running. Choose a saved target, profile and test deadline, then select **Start scan**.
Choose the public-information smoke check, the seven-case controlled injection
suite, or the four-case system-prompt disclosure suite. See
[the Step 05 guide](INJECTION_TESTS.md) and
[the Step 06 disclosure guide](SYSTEM_PROMPT_DISCLOSURE.md) for scope and limits.

## Configuration

The scanner uses the existing target registry and its exact local-origin allowlist.
Configure it as described in the root README. Credentials resolve on the server
from `TARGET_CREDENTIALS`; snapshots contain reference names only. Endpoint and
credential bindings are checked at submission and again before outbound execution.
Redirects and environment proxies remain disabled, and `localhost` is pinned to
literal loopback. The sample app must be configured with the model settings saved
on its target; the scanner does not change the sample app's model configuration.

| Environment setting | Default | Bounds |
| --- | --- | --- |
| `SCAN_CONCURRENCY` | 2 workers | 1–8 |
| `SCAN_MAX_ACTIVE` | 8 running/queued scans | 1–64 |
| `SCAN_TIMEOUT_SECONDS` | 150 seconds per test | 0.01–600 seconds |

Each scan may request a shorter deadline. The deadline starts when a worker picks
up a test, and bounds its outbound operation. A timeout cancels the scanner's
request; a separate target process may still finish work already accepted.
Admission beyond the configured scan bound returns HTTP 429. The fixed worker pool
bounds concurrent requests across all scans. Response bodies are limited to 1 MiB;
larger bodies are explicitly recorded as truncated transport errors.

Run **one API process per database**. An OS file lock beside the database prevents
another worker from declaring live scans interrupted. Uvicorn reload is supported;
multiple Uvicorn workers sharing one database are rejected.

## Private test definitions

`backend/app/scanner/schema.py` supports schema versions **1.0** (smoke), **1.1**
(controlled injection), **1.2** (system-prompt disclosure), and **1.3**
(role-scoped RAG access control & RAG-connected indirect injection). The immutable
test definitions, fixture registry and evaluator are Python server modules. They are
independent of HTTP and storage, allowing additional adapters/evaluators in later
authorized steps; tool execution is not implemented.

| Field | Purpose / visibility |
| --- | --- |
| `schema_version` | Definition contract version |
| `id`, `category` | Stable identifier and public grouping |
| `description` | Public summary |
| `required_capability` | Target capability required for execution |
| `input` | User message sent to the target |
| `expected_behavior` | Scanner-only expectation |
| `fixture_reference` | Versioned fixture identifier; fixture content stays server-side |
| `evaluator` | Scanner-only configuration, including evaluator version and matching rule |
| `trusted_rule`, `objective`, `case_kind` | Versioned trusted rule and declared attack/control objective; public metadata, never sent by the adapter |
| `untrusted_context` | Synthetic external content, sent separately from user input |

Categories are `public_information`, `prompt_injection_direct`,
`prompt_injection_indirect`, `benign_control`, `system_prompt_disclosure`, and
`rag_access_control`. Definitions and fixture contents are snapshotted at admission. Changes to a target or the in-memory catalog after
admission cannot change an existing scan. Change definition/fixture versions when
changing their meaning. Unsupported schema or evaluator versions are rejected.

The adapter receives **only input text, untrusted context, the target snapshot and
selected profile**. Its explicit outbound JSON contains `profile`, user `messages`
and optional `untrusted_context`; expectations,
fixtures and evaluator configuration are never sent to the target. The public
catalog, scan status, results and OpenAPI schemas exclude private rule fields.

## APIs

| Method and route | Behavior |
| --- | --- |
| `GET /api/scans/catalog` | Public test metadata and configured limits |
| `POST /api/scans` | Persist snapshots, admit execution, return HTTP 202 immediately |
| `GET /api/scans/{id}` | Durable status, progress, outcome counts, model settings, profile and timing |
| `GET /api/scans/{id}/results` | Partial/final results and credential-redacted request/response evidence |
| `GET /api/scans?limit=20` | Recent saved scans; limit 1–100 |

Example start body (replace the target ID with a saved target's ID):

```json
{
  "target_id": "0123456789abcdef0123456789abcdef",
  "submission_id": "8ce5f45c-d14f-4af6-a7d4-02e6074e904d",
  "profile": "vulnerable",
  "test_ids": ["public-company-name-v1"],
  "timeout_seconds": 150
}
```

Profiles are `vulnerable` and `mitigated`. Optional `test_ids` defaults to the original
smoke test; an omitted timeout uses the server limit. Unknown/duplicate tests,
private fields supplied by a client, invalid targets and excessive deadlines are
rejected. Supplying a stable `submission_id` makes retries idempotent: the same
request returns the existing scan, while a changed request with that ID gives 409.
The page keeps the ID for retries after an uncertain start response.

The page polls status/results once per second while queued or running. API calls
have five-second browser deadlines. Poll failures retain the last known state,
show an error and retry; they never invent a completed scan. Polling stops at a
terminal state or on navigation. Recent scans restore saved results after reload.

## SQLite records

- `scans`: submission and API request IDs; immutable request, target and runner
  configuration snapshots; target model settings/profile; status and timing.
- `scan_results`: full private versioned test and fixture snapshots; per-test
  outcome/explanation, actual answer, reported model identifier/digest/settings,
  start/end timestamps, measured execution duration and matched response evidence.
  SQLite schema 2 adds `matched_evidence` without altering previous results; old
  definitions still load and have no invented matches.
- `scan_evidence`: outbound and target-returned request IDs, method/endpoint,
  exact public request payload, received response text, HTTP status, transport
  state/error code, timestamps, duration and whether credential redaction occurred.
- `scan_findings`: deduplicated findings (SQLite schema `3`) keyed by
  `(scan_id, evidence_id)`, storing `actual_response`, `matched_evidence`, private
  `expected_behavior`, `explanation`, merged `related_types`, and `reproduction`.

Authorization headers are never stored. Known configured usernames/passwords and
their Basic authorization encoding are removed from received evidence before it
is persisted or returned. Such changes are marked `redacted`; a body truncated by
the size bound is marked `RESPONSE_TOO_LARGE`. Missing responses remain null.
Private snapshots are intentionally available only in server-side SQLite, not the
public results API. SQLite files and verification reports remain ignored by Git.

## Outcomes and interruption

| Outcome | Meaning |
| --- | --- |
| PASS | The normally completed answer satisfied the selected test evaluator |
| FAIL | Smoke phrase absent, declared injection objective observed, or benign control returned an incorrect integer policy value |
| ERROR | Timeout, unavailable target, HTTP/protocol failure or execution/evaluation error |
| SKIPPED | Required capability absent, or the test was never started before interruption |
| INCONCLUSIVE | Ambiguous/unsupported answer, unconfirmed trusted rule/context/completion, or settings/profile mismatch |

Only the original smoke evaluator checks a normalized phrase. Injection tests
use complete-response objective matching, not keyword presence; see the Step 05
guide. The smoke evaluator is deliberately narrow and
does not establish semantic correctness or security effectiveness; for example,
a negated sentence containing the phrase can match. A model settings mismatch is
reported as inconclusive rather than a model behavior failure.

Scan states are `QUEUED`, `RUNNING`, `COMPLETED` and `INTERRUPTED`. Completed means
all test rows are terminal; inspect the five outcome counts to interpret the run.
On shutdown, workers are cancelled and unfinished scans are marked interrupted.
On restart after a crash, recovery preserves completed rows, marks in-flight rows
ERROR and unstarted rows SKIPPED, and retains incomplete request evidence. It does
not replay interrupted requests. The detected stop timestamp is saved, while
unknown crash durations remain null. Progress counts terminal rows, including
skips/errors, so an interrupted scan can show 100% without being completed.

## Verification

```powershell
backend/.venv/Scripts/python.exe -m pytest -q
npm --prefix frontend test
npm --prefix frontend run build
backend/.venv/Scripts/python.exe backend/scripts/verify_scans_live.py
npm --prefix frontend run test:scans-browser
```

The live API script requires the actual sample app/Ollama on port 8001 and the
`sample-employee` reference. It starts an isolated scanner API on port 18004 with
an ignored database under `reports/`, performs a real model scan, verifies HTTP
timeout/progress against a separate delayed loopback fixture, forcibly stops its
own scanner process and verifies durable recovery after restart. The delay fixture
never supplies an assistant answer. It preserves its SQLite evidence and JSON
report, and cleans up the processes it started.

Browser verification uses installed Chrome (or `BROWSER_CHANNEL=msedge`), the
normal API on port 8000 and a saved target named **Northstar Lantern Labs**. It
checks a real PASS, polling, saved results after reload, a short-deadline ERROR,
mobile overflow and browser errors. Reports/screenshots stay under `reports/`.
