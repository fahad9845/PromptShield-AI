# Build rules

## Source and scope

The workspace was empty and this file did not exist on initial inspection. The
user explicitly authorized the Step 01 checklist in their message as the complete
specification. This file records that scope and the subsequently requested Git
workflow; it does not invent requirements for later steps.

- Inspect the workspace before each step. Preserve, verify, and repair existing work.
- Implement only the feature or step currently requested. Stop after completing it.
- Step 01 establishes `frontend/`, `backend/`, `sample_app/`, `test_cases/`,
  `benchmarks/`, `docs/`, and `reports/`.
- Use React, Vite, Tailwind, FastAPI, and SQLite. Check Node, npm, Python, and Git first.
- Backend: `GET /api/health`, environment settings, local CORS, idempotent SQLite
  initialization, and useful error logging.
- Frontend: PromptShield AI branding, responsive navy/slate/cyan layout, welcome
  page, navigation, actual backend status, loading and offline states.
- Maintain README, `.gitignore`, `.env.example`, progress, AI usage, and third-party docs.
- Exclude secrets, local databases, virtual environments, dependencies, and generated
  output from Git. Do not implement a chatbot or scanners in Step 01.
- Verify backend health, actual connected/offline rendering, SQLite initialization,
  and a successful frontend production build.

## Required workflow for every feature and remaining step

Inspect the existing remote before starting the Git handoff. If no repository is
configured, ask once for its URL. Never overwrite an existing remote.

1. Run the relevant checks and fix failures.
2. Review changes and ensure no real secrets are included.
3. Stage only files belonging to the completed feature.
4. Create a meaningful commit describing the feature.
5. Push the current branch with `git push` if upstream tracking exists. Otherwise
   use `git push -u <remote> <current-branch>`.
6. Verify the remote branch contains the intended commit (for example, compare
   `git ls-remote <remote> refs/heads/<current-branch>` with the committed SHA).
7. Report the commit hash, branch, push status, and GitHub commit link.
8. Stop and wait for the next feature prompt.

Never force-push or rewrite published history. If authentication or a rejected
push blocks progress, preserve the local commit and explain the exact next action.
Do not commit or push unrelated changes.
