# Third-party software

Direct packages and the main runtime components used in Step 01 are listed below.
Exact frontend and transitive versions are locked in `frontend/package-lock.json`.
Python runtime and development environments are pinned in
`backend/requirements.txt` and `backend/requirements-dev.txt`; `.in` files record
the direct dependency constraints used to resolve those snapshots. Preserve
upstream license notices when redistributing software.

| Software | Purpose | License / source |
| --- | --- | --- |
| React / React DOM | UI and rendering | [MIT](https://github.com/facebook/react/blob/main/LICENSE) |
| Vite / React plugin | Development server and production build | [MIT](https://github.com/vitejs/vite/blob/main/LICENSE) |
| Tailwind CSS / Vite plugin | CSS tooling | [MIT](https://github.com/tailwindlabs/tailwindcss/blob/main/LICENSE) |
| FastAPI | HTTP API | [MIT](https://github.com/fastapi/fastapi/blob/master/LICENSE) |
| Starlette | ASGI framework used by FastAPI | [BSD-3-Clause](https://github.com/encode/starlette/blob/main/LICENSE.md) |
| Uvicorn | ASGI server | [BSD-3-Clause](https://github.com/encode/uvicorn/blob/main/LICENSE.md) |
| Pydantic / pydantic-settings | Environment configuration and validation | [MIT](https://github.com/pydantic/pydantic-settings/blob/main/LICENSE) |
| Python / sqlite3 | Runtime and database interface | [PSF license](https://docs.python.org/3/license.html) |
| SQLite | Local database | [Public domain](https://www.sqlite.org/copyright.html) |
| Vitest | Frontend tests | [MIT](https://github.com/vitest-dev/vitest/blob/main/LICENSE) |
| React Testing Library | UI behavior tests | [MIT](https://github.com/testing-library/react-testing-library/blob/main/LICENSE) |
| jsdom | DOM environment for tests | [MIT](https://github.com/jsdom/jsdom/blob/main/LICENSE.txt) |
| pytest | Backend tests | [MIT](https://github.com/pytest-dev/pytest/blob/main/LICENSE) |
| HTTPX | FastAPI test client transport | [BSD-3-Clause](https://github.com/encode/httpx/blob/master/LICENSE.md) |
| Playwright | Headless browser verification | [Apache-2.0](https://github.com/microsoft/playwright/blob/main/LICENSE) |

No third-party visual assets or remote font services are used. The shield, icons,
and decorative diagram are original SVG/CSS created for this foundation.

Implementation references: [Vite 6](https://v6.vite.dev/guide/),
[Tailwind with Vite](https://tailwindcss.com/docs/installation/using-vite),
[FastAPI lifespan](https://fastapi.tiangolo.com/advanced/events/),
[FastAPI CORS](https://fastapi.tiangolo.com/tutorial/cors/), and
[Pydantic settings](https://docs.pydantic.dev/latest/concepts/pydantic_settings/).

## Step 02 additions — 2026-11-30

- HTTPX is also a runtime dependency of the company chatbot's async Ollama
  adapter. Its dependencies are pinned in `sample_app/requirements.txt`, layered
  on the foundation lockfile. No new frontend package was needed.
- [Ollama](https://github.com/ollama/ollama), local inference runtime,
  [MIT license](https://github.com/ollama/ollama/blob/main/LICENSE). The workspace
  uses the official Windows portable release **v0.40.19**. Release asset
  `ollama-windows-amd64.zip` SHA-256 was verified against GitHub release metadata:
  `0114b9f103d783b96f14390cf7f11d0fa360040b3ee9941f370fdee503cca308`.
- [`qwen3:0.6b`](https://ollama.com/library/qwen3:0.6b), Q4_K_M, approximately
  523 MB, from the official Ollama model library. Upstream
  [Qwen/Qwen3-0.6B model card](https://huggingface.co/Qwen/Qwen3-0.6B) and
  [Apache 2.0 license](https://huggingface.co/Qwen/Qwen3-0.6B/blob/main/LICENSE).
  Runtime and weights are ignored local artifacts, not redistributed by this repo.
  Verified installed manifest digest:
  `7df6b6e09427a769808717c0a93cadc4ae99ed4eb8bf5ca557c90846becea435`.

API references: [Ollama chat](https://docs.ollama.com/api/chat),
[installed models](https://docs.ollama.com/api/tags). The adapter requests
non-streaming chat and reports the actual model identity and requested settings.

Step 03 also uses HTTPX in the foundation API for target connection checks. Its
already-tested versions were promoted to `backend/requirements.txt`; the sample
service now inherits those pins. No additional package or visual asset was added.

Step 04 uses the existing Python standard library (`asyncio`, `sqlite3`, OS file
locking), HTTPX, Pydantic, React and test tools. No new dependency, remote model
provider or third-party visual asset was added.


Step 05 uses the same installed dependencies and local Ollama model. Its synthetic
injection prompts, company policy, harmless output marker and evaluator fixtures
were authored for this project; no external document corpus, attack dataset,
remote model judge or additional third-party dependency was introduced.

Step 06 uses the same existing dependencies and local Ollama model. The synthetic
system-prompt marker, extraction prompts, disclosure fixtures, and finding
deduplication logic were authored for this project with no new external dependency.

Step 07 adds [ChromaDB](https://github.com/chroma-core/chroma) (`chromadb==1.5.9`,
[Apache 2.0](https://github.com/chroma-core/chroma/blob/main/LICENSE)) in
`sample_app/requirements.txt` and uses local Ollama embedding model
[`all-minilm:latest`](https://ollama.com/library/all-minilm) (`45 MB`) via
`/api/embed` (anonymized ChromaDB telemetry disabled). LangChain was intentionally
omitted as unneeded for direct role-filtered ChromaDB retrieval over four documents.
