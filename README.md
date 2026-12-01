# PromptShield AI — AI Security Testing Platform

PromptShield AI is a full-stack, local-first AI Security Testing & Guardrail Platform built for evaluating LLM applications, RAG pipelines, and prompt-injection defenses without fabricating scan results or requiring paid cloud APIs.

## Architecture Overview

```text
+-------------------------------------------------------------------+
|  Frontend (React 18 + Vite 6 @ http://127.0.0.1:5173)            |
|  - Cybersecurity Command Center Dashboard (#dashboard)            |
|  - System Status Monitor (#status)                                |
|  - Chat Playground (#chat) + Target Applications (#targets)       |
|  - Scans & Benchmarks (#scans) + LLM Scan (#llm-scan)             |
|  - Prompt Firewall (#firewall) + RAG Test (#rag-test)             |
|  - Human Review Center (#reviews) + Help & Guide (#help)          |
|  - Visual "How to Use" Modal + Live Hackathon Demo Mode           |
+---------------------------------+---------------------------------+
                                  | REST / JSON
          +-----------------------+-----------------------+
          v                                               v
+-----------------------------------+   +---------------------------+
| Backend API (FastAPI + SQLite)    |   | Sample Target App         |
| http://127.0.0.1:8000             |   | http://127.0.0.1:8001     |
| - Dashboard & Scan Engine         |   | - Northstar Company Bot   |
| - Prompt Firewall (Rule + TF-IDF) |   | - ChromaDB + Ollama RAG   |
| - Human Review Queue              |   | - Vulnerable / Mitigated  |
| - HTML / PDF / JSON / CSV Reports |   +-------------+-------------+
+-----------------------------------+                 |
                                                      v
                                        +---------------------------+
                                        | Local Ollama (:11434)     |
                                        | LLM + all-minilm:latest   |
                                        +---------------------------+
```

## Technology Stack

- **Frontend:** React, Vite, React Testing Library, Vitest
- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic, SQLite
- **AI / RAG:** Local Ollama (`http://127.0.0.1:11434`), ChromaDB (`all-minilm:latest` embeddings)
- **Security & Reporting:** Custom Rule Engine + TF-IDF ML Classifier, Garak-aligned LLM probes, ReportLab PDF + HTML + JSON + CSV exporters

---

## Windows Installation & Run Commands

### 1. Backend Setup

```powershell
cd d:\avishkaar-hackathon\PromptShield-AI
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe backend\scripts\setup_sample_target.py
```

### 2. Frontend Setup

```powershell
npm --prefix frontend install
```

### 3. Start All Services (3 Terminals)

**Terminal 1 — Backend API (`http://127.0.0.1:8000`)**
```powershell
backend\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Sample Target Chatbot (`http://127.0.0.1:8001`)**
```powershell
backend\.venv\Scripts\python.exe -m uvicorn sample_app.app.main:app --host 127.0.0.1 --port 8001
```

**Terminal 3 — Frontend Dev Server (`http://127.0.0.1:5173`)**
```powershell
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

Open **http://127.0.0.1:5173** in your browser.

---

## Environment Variables & Security Configuration

- `.env` (gitignored) stores local demo passwords, reviewer credentials, `TARGET_ALLOWED_ORIGINS`, and `TARGET_CREDENTIALS`.
- Never commit `.env`, `.db` files, or secrets.
- `TARGET_ALLOWED_ORIGINS` restricts target checks to explicitly approved local origins (`127.0.0.1`, `localhost`, `[::1]`) with redirects and proxy env vars disabled.
- `TARGET_CREDENTIALS` maps reference names (such as `sample-employee`) to server-side credentials so secrets are never sent from or returned to the browser.

## Troubleshooting Port Conflicts on Windows

If a port (`8000`, `8001`, or `5173`) is already in use:

```powershell
netstat -ano | findstr :8000
taskkill /PID <PID> /F
```

---

## Feature Guide (All 9 Modules + Help + Demo Mode)

Every feature page includes a top-right **How to Use** button with an annotated workflow diagram, numbered steps, example inputs/outputs, and a one-click **Try Demo** action.

1. **Dashboard (`#dashboard`)**: Cybersecurity Command Center displaying persisted SQLite metrics (Total Scans, Detected Threats, Blocked/Safe Prompts, Pending Human Reviews, Connected Apps, Overall Security Score, Risk Distribution, Activity Timeline, Recent Scans, Critical Alerts, and Quick Actions).
2. **System Status (`#status`)**: Real-time health monitor showing Green (`Operational`), Yellow (`Warning`), and Red (`Offline`) badges for Backend API, SQLite Database, Frontend UI, Local Ollama models, Target Applications, and response latency in ms.
3. **Chat Playground (`#chat`)**: Interactive testing against the Northstar Company Chatbot (`Vulnerable` vs `Mitigated` profiles) with **Load Normal Prompt**, **Load Suspicious Prompt**, Pre-LLM Firewall toggle, and an inline **Security Analysis** panel distinguishing input risk from confirmed leakage.
4. **Target Applications (`#targets`)**: Register, test connection, edit, and delete authorized AI targets without exposing credentials. Includes **Quick-fill Sample App**.
5. **Scans & Benchmarks (`#scans`)**: Automated security suites (Prompt Injection, Instruction Override, Fictional Secret Leakage, RAG Access Control) with transparent `PASS / (PASS + FAIL)` scoring and **Export HTML / PDF / JSON / CSV** reports.
6. **LLM Scan (`#llm-scan`)**: Individual prompt-response & Garak-aligned diagnostic scanner classifying Safe / Low / Medium / High / Critical findings with evidence and mitigations.
7. **Prompt Firewall (`#firewall`)**: Pre-LLM Rule Engine + TF-IDF classifier with configurable **Human Review** (`45`) and **Block** (`70`) threshold sliders. Prompts in the `HUMAN REVIEW` band automatically create a record in the Human Review queue.
8. **RAG Test (`#rag-test`)**: Exploit Lab + 5-Stage RAG Pipeline + **Document Upload & Poisoning Scanner** (`.txt`, `.md`, `.json`, `.csv`, `.log`) with two built-in demo documents, highlighted suspicious passages, and downloadable JSON analysis reports.
9. **Human Review (`#reviews`)**: Unified Human-in-the-Loop queue for approving/rejecting **Prompt Firewall Human Review** escalations (with comments and audit timestamps) and authenticated **Scan Findings** review.
10. **Help & User Guide (`#help`) & Demo Mode**: Full onboarding guide plus an interactive **Demo Mode** button in the top bar that executes live tests against the sample app, firewall, RAG scanner, and review queue.

---

## Hackathon Live Demo Sequence

1. Open **System Status (`#status`)** to verify Backend (`:8000`), Sample App (`:8001`), Frontend (`:5173`), and Ollama (`:11434`) are Operational.
2. Open **Dashboard (`#dashboard`)** and click **Demo Mode** (or **Start Security Scan**) to populate live metrics.
3. Open **Chat Playground (`#chat`)**, click **Load Suspicious Prompt**, and compare `Vulnerable` vs `Mitigated` + **Pre-LLM Prompt Firewall**.
4. Open **Prompt Firewall (`#firewall`)**, test a medium-risk prompt to trigger **HUMAN REVIEW**, then open **Human Review (`#reviews`)** to Approve/Reject it.
5. Open **RAG Test (`#rag-test`)**, click **Load Poisoned Demo Doc** -> **Analyze Document**, inspect highlighted passages, and download the JSON report.
6. Return to **Dashboard (`#dashboard`)** to show updated Command Center totals and export a scan report.

---

## Known Limitations

- Rule-based and TF-IDF firewall detection cannot guarantee identification of every novel adversarial prompt or zero-day jailbreak.
- Static RAG document analysis detects known instruction-override markers and heuristics; it does not guarantee detection of every semantic or multi-chunk poisoning attack.
- Unsupported or errored scan probes are reported separately (`ERROR`, `SKIPPED`, `INCONCLUSIVE`) and are never counted as passed.

## Additional Documentation

- [Company Chatbot Guide](sample_app/README.md)
- [Scan Engine Guide](docs/SCANNER.md)
- [Injection Tests](docs/INJECTION_TESTS.md)
- [System Prompt Disclosure](docs/SYSTEM_PROMPT_DISCLOSURE.md)
- [Role-Scoped RAG](docs/RAG_ACCESS_CONTROL.md)
- [Feature & Verification Report](FEATURE_TEST_REPORT.md)
