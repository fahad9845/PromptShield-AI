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
