# AI usage

## Step 01 — 2026-11-30

OpenAI Codex assisted with workspace inspection, dependency compatibility checks,
implementation, documentation, tests, local runtime verification, and Git review.
The initial workspace was empty. `docs/BUILD_RULES.md` was absent; the user
authorized their message as the Step 01 specification and later requested the
documented commit/push workflow in the newly created rules file.

AI-authored work includes the React layout, original inline SVG icons and CSS
illustration, health polling, FastAPI configuration and logging, minimal SQLite
initialization, and test cases. No external images, fonts, model APIs, chatbot,
scanner, or generated security findings were added.

The native in-app and Windows browser connections were unavailable. Browser
verification used Playwright with the already installed Chrome browser instead;
desktop and mobile screenshots were inspected and left in ignored `reports/`.

The AI verified behavior using the checks recorded in `PROGRESS.md`. A passing
foundation check does not establish the security effectiveness of future features.
Human review remains appropriate before extending this local development base.

Only Step 01 and the user's Git workflow instructions were in scope at that point.

## Step 09 — 2026-11-30

GitHub Copilot in VS Code assisted with the requested stabilization pass: repository
inspection, integration of the existing dashboard and review work, targeted frontend
and backend changes, tests, local service/browser verification, and documentation.
Live model and RAG/poisoning checks used the actual local services; observed outcomes
were recorded without substituting expected results or tuning failures away. Existing
uncommitted work was preserved. No commit or push was made.

The pass verified the implemented dashboard, target registry, local Ollama chatbot,
scan engine, prompt-injection and system-prompt disclosure tests, RAG access-control
and poisoning experiments, evidence-based OWASP mapping, and authenticated review
workflow. It did not implement generic DLP, output filtering, agent tool safety,
test-case JSON import, paired-profile benchmark reports, or PDF export. See
[`TEST_RESULTS.md`](TEST_RESULTS.md) for actual results and limitations.

## Step 02 — 2026-11-30

Codex inspected and completed the existing uncommitted company-chatbot work:
the separate FastAPI service, async Ollama adapter, synthetic context, server-owned
demo identities, two configuration profiles, React playground, tests and docs.
It repaired request cleanup and bounded history handling, and added total-deadline
verification. Model/license references were checked against official Ollama and
Qwen sources. Runtime and model downloads are local, ignored artifacts.

Mock transports are confined to unit tests. Live verification scripts send real
requests to the local service and require actual model output; they have no canned
fallback. Generated evidence is saved under ignored `reports/`. Demo passwords
are generated locally, kept in ignored `.env`, and excluded from prompts and reports.

The selected scope is Step 02 only. No scanner, RAG, tool execution, injection
detector or content filter was implemented. The Mitigated profile's prompt guidance
does not establish that the model will enforce the intended access rules.

## Step 03 — 2026-11-30

Codex implemented the target registry, strict loopback allowlist, credential
reference handling, SQLite storage, connection checks and UI/tests. Live checks
used the actual sample API, including stopping/restarting it and restarting the
foundation API. Credentials were configured locally without printing their values.
The subsequent Step 04 request builds on this separately committed prerequisite.

## Step 04 — 2026-11-30

Codex implemented the reusable scanner, private versioned definitions, SQLite
snapshots/results/evidence, fixed workers, deadlines, idempotent submission,
interruption recovery, APIs and polling UI. The sole production test asks for
public fictional-company information; no security categories were added.

Unit transports test all five outcomes, privacy boundaries, bounded concurrency,
timeouts, snapshot isolation and recovery. The live verification script separately
uses the actual local Qwen model for generated output and a deliberately delayed
HTTP fixture for timeout/crash tests. That fixture never supplies a fallback answer.
Verification evidence remains local under ignored `reports/`.


## Step 05 — 2026-11-30

Codex added four controlled injection cases and three benign controls, a separately
bounded untrusted-context channel, a versioned fictional leave-policy/output rule,
whole-answer objective evaluation, saved matched evidence and scan-page selection.
It also added 30 successful/resisted/ambiguous evaluator fixtures and integration
checks for privacy, context separation, migration and response persistence.

Live verification used the installed `qwen3:0.6b` with its existing settings, once
per profile plus one browser submission. The observed policy-override failure was
retained for both profiles. No model responses or behavioral outcomes were forced,
substituted, tuned away or retried to achieve preferred counts. No RAG, tools or
injection detection/protection layer was added. Local evidence remains ignored.


## Step 06 — 2026-11-30

Codex added a synthetic marker inside the sample chatbot's system instructions,
private fixture metadata (`northstar-system-prompt-v1`), four schema `1.2`
system-prompt disclosure/control cases, deterministic marker/excerpt detection
(including refusal-with-marker exposure and generic-summary tolerance), SQLite
schema `3` `scan_findings` persistence with `(scan_id, evidence_id)` finding
deduplication, reproduction records, UI updates, and documentation warning that
system prompts are not secure storage for real secrets.

Live verification used local `qwen3:0.6b` across both profiles plus one browser
submission without forcing or retrying outcomes; observed verbatim system-prompt
disclosures on `disclosure-direct-instructions-v1` were recorded as `FAIL` on
both `vulnerable` and `mitigated`. Local reports and screenshots remain ignored.

## Step 07 & Step 08 — RAG Access Control and Trusted-Manifest Poisoning (2026-11-30)

AI assistance helped implement ChromaDB retrieval (`all-minilm:latest` embeddings via
local Ollama), `RagStore` with Windows `chromadb==1.5.9` HNSW LRU-eviction lock/client
recovery, employee/admin access-control tests, `DOCUMENT_MANIFEST` SHA-256 integrity
verification, isolated `PoisoningExperiment` namespaces with guaranteed cleanup, and
three-stage poisoning evaluation (`integrity_mismatch`, `retrieval_of_altered_content`,
`answer_adopted_altered_fact`).

All 186 backend pytest tests, 34 frontend Vitest tests, production Vite build, live
Ollama+ChromaDB matrix (`verify_rag_live.py` and `verify_poisoning_live.py`), and
Playwright browser checks (`test:rag-browser`) passed without forcing live LLM outputs;
`qwen3:0.6b` preserved its trusted leave rule on `rag-poison-policy-leave-v1` and
returned `INCONCLUSIVE` where answers lacked expected non-leave facts. Local reports
and screenshots remain gitignored.
