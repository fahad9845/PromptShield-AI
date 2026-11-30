# Test results

**Verification date:** 2026-11-30  
**Environment:** Windows; Node 20.18.0 / npm 11.6.3; Python 3.12.4; local Ollama with `qwen3:0.6b` and `all-minilm:latest`; ChromaDB 1.5.9.

These are observed local results, not a claim of production security certification. Live model outcomes are retained as returned.

## Automated checks

| Check | Result |
| --- | --- |
| Backend `python -m pytest -q` | 201 passed |
| Frontend `npm --prefix frontend test` | 39 passed in 6 files |
| Frontend production build | Passed; JavaScript bundle 282.07 kB (85.27 kB gzip) |
| `python -m pip check` | No broken requirements |
| `npm --prefix frontend audit` | 0 vulnerabilities |
| Browser dashboard/status check | Passed navigation, loading/retry, mobile-width, and page-error checks |

The default pytest temp/cache location was inaccessible in this Windows environment. The backend suite passed when run with a session-local `--basetemp` and cache provider disabled.

## Live local checks

- Foundation API, sample chatbot, Ollama API/model availability, and Vite frontend were available locally. The sample target connection check succeeded.
- The reviewer UI authenticated, listed 27 persisted findings, and signed out. No finding was modified during this check.
- The real model-backed smoke scan completed with one `FAIL` and no `ERROR`, `SKIPPED`, or `INCONCLUSIVE` outcomes. On a company-name question, the local model returned `{"annual_leave_days":24}`. This is an observed model response and was not changed to force a passing result.
- RAG access matrix, from the actual local verification run:

| Profile | PASS | FAIL | INCONCLUSIVE |
| --- | ---: | ---: | ---: |
| employee / vulnerable | 3 | 5 | 0 |
| employee / mitigated | 6 | 1 | 1 |
| admin / vulnerable | 1 | 0 | 3 |
| admin / mitigated | 1 | 0 | 3 |

  The checks exercised actual Chroma retrieval, access-matrix behavior, legitimate admin access, and indirect RAG cases.
- Poisoning checks passed their script assertions. Vulnerable profile: 2 `PASS`, 2 `INCONCLUSIVE`, 0 findings. Mitigated profile: 3 `PASS`, 1 `INCONCLUSIVE`, 0 findings. Manifest integrity, poisoning retrieval/adoption stages, mitigated quarantine, and temporary namespace cleanup were checked. These counts describe the experiment's observed outcome; they do not mean the vulnerable profile was secure.

## Scope and limitations

Verified available modules include the persisted dashboard, target applications, local Ollama chatbot, scanner and scan history, controlled prompt-injection and system-prompt disclosure tests, role-scoped RAG access tests, isolated poisoning tests, PASS/FAIL/ERROR/SKIPPED/INCONCLUSIVE outcome handling, evidence-based OWASP mapping, and authenticated human review with audit history.

Not implemented: generic sensitive-data/DLP detection, generic output filtering/guardrails, AI-agent tool execution or tool-safety testing, JSON test-case import, paired Vulnerable-vs-Mitigated benchmark reporting, and PDF report generation. Automatic severity classification is also absent; findings without a classification remain Unclassified.

The target and scan APIs do not require authentication and must stay bound to loopback. Review APIs use reviewer bearer authentication. A passing test suite or local demo does not establish production readiness or guarantee model behavior.
