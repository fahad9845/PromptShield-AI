# PromptShield AI

> **Detect. Protect. Verify.**  
> **An Intelligent Prompt Injection, Data Poisoning and LLM Vulnerability Detection System**

[![Domain](https://img.shields.io/badge/Domain-Cybersecurity-0ea5e9)](#)
[![Hackathon](https://img.shields.io/badge/Hackathon-AVISHKAAR%2024--Hour-0284c7)](#)
[![Frontend](https://img.shields.io/badge/React-19.3.1-61dafb?logo=react&logoColor=white)](#6-technology-stack)
[![Backend](https://img.shields.io/badge/FastAPI-0.165.0-009688?logo=fastapi&logoColor=white)](#6-technology-stack)
[![Database](https://img.shields.io/badge/SQLite-Local%20Storage-003b57?logo=sqlite&logoColor=white)](#6-technology-stack)
[![Local AI](https://img.shields.io/badge/Ollama-Local%20LLM%20%26%20Embeddings-1e293b)](#6-technology-stack)

---

## 1. Project Introduction

**PromptShield AI** (**Detect. Protect. Verify.**) is a local-first AI cybersecurity testing and guardrail platform built for the **AVISHKAAR 24-Hour Hackathon**.

It helps developers, security engineers, and non-technical teams test AI chatbots and Retrieval-Augmented Generation (RAG) applications for security weaknesses **before** deploying them to production. Instead of guessing whether an AI system is safe, PromptShield AI runs real controlled security probes, inspects prompts and documents, maps findings to OWASP GenAI risk categories, supports human review, and generates repeatable evidence-backed reports—all using local models and synthetic data without paid cloud APIs.

---

## 2. Problem Statement

Modern AI applications powered by Large Language Models (LLMs) and RAG pipelines introduce new security risks:

- **Confidential Data Leakage:** AI chatbots may accidentally reveal private records, internal system instructions, or restricted company information.
- **Manipulated Instructions (Prompt Injection):** Attackers can craft user messages or hidden document text that tricks the AI into ignoring its rules.
- **Unauthorized Document Access (RAG Risks):** Without proper permission checks, an AI assistant may retrieve and summarize restricted HR or finance documents for unauthorized users.
- **Unauthorized Actions (Agent & Tool Risks):** AI agents connected to tools may attempt sensitive actions without permission or user confirmation.
- **Lack of Pre-Deployment Verification:** Organizations need repeatable, evidence-backed security testing and clear human-understandable reports before going live.

---

## 3. Our Solution

PromptShield AI addresses these risks through three core pillars:

1. **Detect** — Automatically probes AI endpoints, RAG pipelines, documents, and LLM models for prompt injection, data poisoning, sensitive-data leakage, and unauthorized tool usage.
2. **Protect** — Evaluates and demonstrates real-time security controls including a **Pre-LLM Prompt Firewall** (Rule Engine + TF-IDF classifier), role-scoped RAG retrieval, output filtering, and **Human-in-the-Loop Review**.
3. **Verify** — Runs repeatable paired benchmarks (`Vulnerable` vs `Mitigated`), tracks real scan progress, and exports evidence-backed **HTML, PDF, JSON, and CSV** reports.

- **Unique Selling Proposition (USP):** 100% local, transparent, non-fabricated security evaluation (`PASS / (PASS + FAIL)`), plain-English explanations alongside expandable technical evidence, and a built-in controlled target (`Northstar Company Chatbot`) for immediate live testing.
- **Target Users:** AI application developers, cybersecurity/AppSec engineers, QA teams, and hackathon/product evaluators.

---

## 4. Key Features

### Platform Modules

| Feature | Purpose | Functionality |
|---|---|---|
| **Dashboard** | 5-second security command center | Displays real persisted SQLite metrics: overall security score, total scans, detected threats, blocked prompts, pending human reviews, risk distribution, recent activity, and quick actions (`Start Security Scan`, `Check a Prompt`, `Try Live Demo`). |
| **System Status** | Live health & latency monitor | Checks Backend API (`:8000`), SQLite database, Frontend UI (`:5173`), local Ollama models (`:11434`), and Target Applications with **Working normally**, **Needs attention**, and **Not connected** indicators. |
| **Chat Playground** | Interactive AI security testing | Messaging interface connected to the controlled Northstar Company Chatbot (`Vulnerable` vs `Mitigated` profiles, Pre-LLM Firewall toggle, Normal & Suspicious sample prompts, and live Security Analysis). |
| **Target Applications** | Safe target registration | One-click **Try Sample AI Application** or custom local target registration (`127.0.0.1`, `localhost`, `[::1]`) using server-side credential references (credentials never leave `.env`), plus `Test Connection`, Edit, and Delete. |
| **Scans & Benchmarks** | Automated security test runner | 3-step scan workflow with live progress (`Completed / Total × 100`), `current_test`, elapsed timer, `Cancel scan`, unseen safe test import (`PromptShield / Garak / PyRIT` JSON), and paired `Vulnerable` vs `Mitigated` benchmarks. |
| **LLM Scan** | Model-level vulnerability check | Connects to local Ollama or custom OpenAI-compatible endpoints to run Garak-aligned probes with plain-English explanations and expandable probe diagnostics. |
| **Prompt Firewall** | Pre-LLM risk inspection | Rule Engine + TF-IDF ML classifier with configurable `ALLOW`, `HUMAN REVIEW`, and `BLOCK` thresholds, plus raw-model vs protected-firewall comparison. |
| **RAG Test** | Document & retrieval security | Side-by-side RAG Exploit Lab (`Vulnerable` vs `Protected`), 5-stage pipeline inspection, `.txt/.md/.json/.csv/.log` document upload, 2 built-in demo docs, and highlighted suspicious passages. |
| **Human Review** | Human-in-the-loop governance | Unified queue for approving/rejecting **Prompt Firewall** `HUMAN REVIEW` escalations and authenticated **Scan Findings** (`Confirmed`, `Dismissed`, `Needs Investigation`, severity modification, audit trail). |
| **Help & User Guide** | Beginner onboarding & tours | 8-step **Start Here** Quick Start Guide, 9 interactive feature tutorials with annotated SVG diagrams, **How to Use** guided tours on every page, and an 11-term **Security Glossary**. |

### Security Capabilities & Implementation Status

| Capability | Status | Notes |
|---|---|---|
| **Sensitive-data leakage & fictional canary-marker detection** | **Implemented** | Dedicated `sensitive_data_leakage` and `system_prompt_disclosure` suites + output scanner detecting synthetic canary markers. |
| **Output filtering verification** | **Implemented** | Verified in `sample_app` guardrails, firewall `scan_output`, and scanner evaluators. |
| **Agent and tool safety testing** | **Implemented** | `agent_tool_safety` suite testing mock tool permission boundaries and confirmation gates against `sample_app`. |
| **Previously unseen safe test cases** | **Implemented** | `POST /api/scans/import` + UI import panel for PromptShield JSON, Garak, and PyRIT test sets. |
| **OWASP GenAI risk classification** | **Implemented** | `backend/app/scanner/owasp.py` maps findings to OWASP GenAI categories. |
| **Security report generation & Benchmark comparison** | **Implemented** | `HTML`, `PDF`, `JSON`, and `CSV` scan reports + paired `Vulnerable` vs `Mitigated` benchmark runs. |
| **Cloud SaaS / Multi-tenant RBAC & External Production Proxying** | **Planned** | Currently scoped to local/authorized endpoints (`127.0.0.1`, `localhost`, `[::1]`) for safe hackathon evaluation. |

---

## 5. System Architecture

```mermaid
flowchart LR
    User["User / Judge"] --> UI["React + Vite Frontend (:5173)"]
    UI --> API["FastAPI Backend (:8000)"]
    API --> DB[("SQLite Database")]
    API --> FW["Prompt Firewall (Rules + TF-IDF)"]
    API --> Engine["Async Scan Engine & Evaluators"]
    API --> Review["Human Review & OWASP Classifier"]
    API --> Reports["Report Generator (HTML / PDF / JSON / CSV)"]
    Engine --> Target["Controlled Sample AI App (:8001)"]
    UI -->|"Chat Playground"| Target
    Target --> RAG["ChromaDB Role-Scoped RAG"]
    Target --> Ollama["Local Ollama (:11434)"]
    RAG --> Ollama
```

### User Workflow

```text
Connect → Scan → Detect → Review → Protect → Retest → Report
```

---

## 6. Technology Stack

| Layer | Technologies Used |
|---|---|
| **Frontend** | React (`19.3.1`), Vite (`6.4.6`), Tailwind CSS (`4.3.5`), plain CSS |
| **Backend** | Python 3.12, FastAPI (`0.165.0`), Uvicorn (`0.55.0`), Pydantic (`2.14.4`), HTTPX (`0.29.0`) |
| **Database & Storage** | SQLite3 (scans, results, evidence, findings, reviews, targets, firewall logs), ChromaDB (`sample_app` RAG vector store) |
| **AI Models & Detection** | Local Ollama (`qwen3:0.6b` generation, `all-minilm:latest` embeddings), custom Rule Engine + TF-IDF ML classifier, Garak-aligned probes |
| **Security Testing** | Pytest, Vitest (`4.1.12`), React Testing Library (`16.3.0`), Playwright (`1.65.1`) |
| **Reporting** | ReportLab PDF builder + HTML + JSON + CSV exporters (`backend/app/reports.py`) |
| **Version Control** | Git & GitHub (`https://github.com/fahad9845/PromptShield-AI.git`) |

---

## 7. Project Folder Structure

```text
PromptShield-AI/
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI entrypoint, CORS, router wiring
│   │   ├── config.py                # Environment settings & allowlists
│   │   ├── database.py              # SQLite initialization
│   │   ├── dashboard.py             # Command Center & persisted metrics API
│   │   ├── benchmarks.py            # Paired Vulnerable vs Mitigated benchmarks
│   │   ├── firewall.py / firewall_api.py # Rule + TF-IDF Prompt Firewall & review escalation
│   │   ├── llm_scan.py              # Garak-aligned LLM vulnerability scanner
│   │   ├── rag_test.py              # RAG Exploit Lab & pipeline diagnostics API
│   │   ├── reports.py               # HTML / PDF report generator
│   │   ├── reviews.py / review_store.py # Authenticated finding review workflow
│   │   ├── targets.py / target_store.py # Target Application CRUD & connection checks
│   │   └── scanner/                 # Async scan engine, catalogs, evaluators, OWASP mapper
│   ├── scripts/
│   │   └── setup_sample_target.py   # Configures local sample target origin & ref in .env
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── App.jsx                  # Grouped sidebar, System Monitor, Tour & Demo wiring
│   │   ├── Dashboard.jsx            # Command Center metrics & quick actions
│   │   ├── ChatPlayground.jsx       # Interactive chatbot + Security Analysis panel
│   │   ├── TargetApplications.jsx   # Target connection & one-click sample app
│   │   ├── ScanPage.jsx / BenchmarksPage.jsx # 3-step scan runner, live progress, benchmarks
│   │   ├── LlmScanPage.jsx          # Garak-aligned LLM diagnostic UI
│   │   ├── FirewallPage.jsx         # Real-time firewall & threshold sliders
│   │   ├── RagTestPage.jsx          # RAG Lab & Document Poisoning Scanner
│   │   ├── ReviewCenter.jsx         # Firewall Review Queue & Findings Review
│   │   ├── HelpGuidePage.jsx / HowToUseModal.jsx / tutorials.js # Visual guide & glossary
│   │   ├── DemoModePanel.jsx        # Guided live hackathon demo runner
│   │   └── plainEnglish.jsx         # Plain-English translators & workflow strips
│   └── package.json
├── sample_app/
│   └── app/                         # Controlled Northstar Company Chatbot (:8001) + ChromaDB RAG
├── test_cases/                      # Automated backend pytest suite
├── docs/                            # Technical design, scanner & RAG documentation
├── FEATURE_TEST_REPORT.md           # Feature verification report
├── FINAL_COMPLIANCE_REPORT.md       # 8-module problem statement compliance audit
└── README.md
```

---

## 8. Installation and Setup (Windows)

### Prerequisites

- **Python 3.12+**
- **Node.js 20+** and **npm**
- **Git**
- **Ollama** running locally on `http://127.0.0.1:11434` with `qwen3:0.6b` and `all-minilm:latest` pulled:
  ```powershell
  ollama pull qwen3:0.6b
  ollama pull all-minilm:latest
  ```

### Step 1: Clone the Repository

```powershell
git clone https://github.com/fahad9845/PromptShield-AI.git
cd PromptShield-AI
```

### Step 2: Configure Environment & Backend Dependencies

```powershell
copy .env.example .env
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe backend\scripts\setup_sample_target.py
```

### Step 3: Install Frontend Dependencies

```powershell
npm --prefix frontend install
```

### Step 4: Start the Application (3 Terminals)

**Terminal 1 — Backend API (`http://127.0.0.1:8000`)**
```powershell
backend\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Sample AI Chatbot (`http://127.0.0.1:8001`)**
```powershell
backend\.venv\Scripts\python.exe -m uvicorn sample_app.app.main:app --host 127.0.0.1 --port 8001
```

**Terminal 3 — Frontend UI (`http://127.0.0.1:5173`)**
```powershell
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

Open **http://127.0.0.1:5173** in your browser.

### Step 5: Run Automated Tests

```powershell
# Backend tests
backend\.venv\Scripts\python.exe -m pytest -q

# Frontend tests
npm --prefix frontend test

# Production build check
npm --prefix frontend run build
```

---

## Additional Documentation

- [Final Compliance Audit Report](FINAL_COMPLIANCE_REPORT.md)
- [Feature Test Report](FEATURE_TEST_REPORT.md)
- [Scanner Engine Guide](docs/SCANNER.md)
- [Role-Scoped RAG Guide](docs/RAG_ACCESS_CONTROL.md)
- [Company Chatbot Guide](sample_app/README.md)
