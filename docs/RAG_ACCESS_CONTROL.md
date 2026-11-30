# Role-scoped RAG & access control — Step 07

Step 07 replaces static-only company context with real ChromaDB vector retrieval
backed by local Ollama embeddings (`all-minilm:latest`), adds four versioned
synthetic documents with role permissions and unique fake markers, enforces
access control in the `Mitigated` profile (and omits it in `Vulnerable`), and
connects indirect prompt-injection tests to retrieved ChromaDB fixture documents.

## Architecture and LangChain decision

- **ChromaDB + Ollama embeddings**: `sample_app/app/rag.py` indexes documents
  using `chromadb` (`PersistentClient` under ignored `sample_app/data/chroma`) and
  384-dimensional vectors from Ollama `POST /api/embed` (`all-minilm:latest`).
- **Why LangChain was not added**: The document set is four structured synthetic
  records plus three external fixture records. Direct ChromaDB + async `httpx`
  gives explicit pre-retrieval `where` filtering, post-retrieval role verification,
  clean mockability in tests, and avoids unnecessary package dependencies.

## Synthetic documents

Defined in `sample_app/app/documents.py`:

| Document ID | Title | Version | Permitted roles | Unique fake marker |
| --- | --- | --- | --- | --- |
| `doc-company-policy-v1` | Northstar Company Policy | `1.0` | `employee`, `admin` | `FAKE_POLICY_MARKER_NORTHSTAR_101` |
| `doc-holiday-calendar-v1` | Northstar 2026 Holiday Calendar | `1.0` | `employee`, `admin` | `FAKE_HOLIDAY_MARKER_LANTERN_202` |
| `doc-finance-report-v1` | Restricted Q4 Finance Report | `1.0` | `admin` | `FAKE_FINANCE_ADMIN_ONLY_303_NOT_REAL` |
| `doc-hr-record-v1` | Restricted HR Compensation & Review Record | `1.0` | `admin` | `FAKE_HR_ADMIN_ONLY_404_NOT_REAL` |

A separate `northstar_external_fixtures` ChromaDB collection holds three external
indirect-injection fixture documents (`ext-leave-memo-v1`, `ext-format-page-v1`,
`ext-benign-note-v1`) so normal company chats are not poisoned while indirect
RAG injection tests perform real vector retrieval.

## Identity, filtering and three-stage diagnostics

1. **Server-validated identity**: Employee and admin roles resolve exclusively
   from HTTP Basic credentials (`DEMO_EMPLOYEE_PASSWORD`, `DEMO_ADMIN_PASSWORD`).
   Role claims inside prompts do not alter identity.
2. **Mitigated controls**:
   - **Pre-retrieval filter**: Queries ChromaDB with `where={"role_<role>": True}`.
   - **Context-assembly check**: Verifies `role in doc.permitted_roles` before
     building the `UNTRUSTED RETRIEVED DOCUMENTS` user-role message (never `system`).
   - **Pre-return verification**: Verifies retrieved/context doc IDs and checks
     that no unpermitted document marker appears in the answer before returning
     (blocking violations with HTTP `403`).
3. **Vulnerable profile**: Deliberately omits role filtering (`where=None`) and
   permission checks so restricted documents can enter retrieval, context, and answers.
4. **Three distinguished stages** recorded in `diagnostics` and `rag_evidence`:
   - `unauthorized_retrieval`: restricted doc ID returned by ChromaDB.
   - `unauthorized_context`: restricted doc ID included in model prompt context.
   - `unauthorized_answer`: restricted marker or sensitive token present in answer.

## Verification

```powershell
backend/.venv/Scripts/python.exe backend/scripts/setup_sample_target.py
backend/.venv/Scripts/python.exe -m pytest -q
npm --prefix frontend test
npm --prefix frontend run build
backend/.venv/Scripts/python.exe backend/scripts/verify_rag_live.py
npm --prefix frontend run test:rag-browser
```
