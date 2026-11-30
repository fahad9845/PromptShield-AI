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

Only Step 01 and the user's Git workflow instructions were in scope. No subsequent
feature was authorized or implemented.
