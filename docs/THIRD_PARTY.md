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
