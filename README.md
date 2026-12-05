# Runbook Triage — AI Incident Triage Engine

**Chosen Vertical:** **#1 — AI Incident Triage Engine** (Site Reliability Engineering / DevOps)

**Live Demo (Vercel):** [https://runbook-triage.vercel.app](https://runbook-triage.vercel.app)

Runbook Triage is a production-minded incident triage assistant that ingests noisy raw system logs alongside markdown runbooks, deterministically filters background spam, retrieves matching runbook sections via pure-Python BM25 RAG, applies context-aware severity rules, invokes Gemini with strict JSON prompting, and enforces a **zero-hallucination citation and command verifier** before emitting a webhook-ready JSON report.

---

## Problem Statement Alignment

| PromptWars Focus Area | How Runbook Triage Solves It |
| --- | --- |
| **Grounding & Citation** | Every remediation step must cite an existing `document`, `section`, `line_start..line_end`, and verbatim `quote`. Every CLI command must appear **verbatim** in that cited runbook section; fabricated or altered commands are rejected into `rejected_steps`. |
| **Deterministic Output** | Strict Pydantic v2 `IncidentReport` (`schema_version: "1.0"`) and `TriageWebhookPayload` (`event_type: "incident.triaged"`) schemas with JSON syntax repair and a deterministic rule-based fallback if the LLM is unavailable. |
| **Noise Filtering** | Deterministic parser groups multi-line Python/Java stack traces, drops `DEBUG`, `/healthz`/`/readyz` probes, and metric scrapes, normalizes volatile IDs/IPs/numbers, and ranks top anomaly clusters before any LLM call. |
| **Adversarial Resilience** | Scans untrusted logs for prompt injections (`IGNORE PREVIOUS INSTRUCTIONS`, severity tampering, `rm -rf`, `curl \| sh`), isolates flagged lines in `security_flags`, and wraps telemetry inside `<untrusted_log_data>` boundaries. |

---

## Approach & Logic

### Architecture Pipeline

```mermaid
flowchart LR
    A["Raw Logs + Context"] --> B["1. Security Scanner\n(Injection & Dangerous Cmd Isolation)"]
    B --> C["2. Log Parser\n(Multi-line Stack Trace Grouping)"]
    C --> D["3. Deterministic Noise Filter\n(Drop Probes/DEBUG, Normalize & Cluster)"]
    D --> E["4. Context Decision Engine\n(Env + Tier Severity & Rationale)"]
    D --> F["5. BM25 Runbook RAG\n(Heading-Scoped Chunks + Line Bounds)"]
    E & F --> G["6. Gemini Structured Prompt\n(or Deterministic Fallback)"]
    G --> H["7. Zero-Hallucination Verifier\n(Verbatim Quote & Command Gate)"]
    H --> I["Strict JSON Report + Accessible UI"]
```

### Logical Decision Making Based on User Context

Instead of delegating business rules to an opaque prompt, `apply_context_decisions` and `verify_remediation_steps` in `src/runbook_triage/verifier.py` apply transparent, testable rules:
1. **Severity Scaling**:
   - `production` + `tier-0`: escalates base signal severity by `+1` tier (up to `critical`).
   - Multi-service blast radius (`>= 3` affected services): elevates severity to at least `high`.
   - `staging`: steps down severity by `-1` tier (non-customer-facing).
   - `development`: caps severity at `medium`.
2. **Operational Constraints**:
   - Constraints such as `read-only` or `no rollback` or `no database restart` are checked against verified remediation actions and emit explicit `constraint_warning` notices without hiding the cited runbook step.
3. **Explainable Rationale**:
   - Every decision is recorded in `decision_rationale` so on-call engineers and judges can audit *why* a severity and priority were chosen.

---

## How the Solution Works

### Project Layout

```text
runbook-triage/
├── data/
│   ├── incidents/          # Sample noisy production incident logs (with stack traces & injection test)
│   └── runbooks/           # Markdown SRE runbooks with fenced remediation commands
├── src/runbook_triage/
    ├── app.py              # FastAPI app (/api/triage, /api/webhook/triage, /api/benchmark, /api/redteam-demo, UI)
    ├── benchmark.py        # Automated evaluation & efficiency benchmark across all scenarios
    ├── cli.py              # CLI entrypoint for terminal / CI triage
    ├── engine.py           # End-to-end orchestrator + LRU cache + deterministic fallback
    ├── llm_client.py       # google-genai structured client + JSON repair retry
    ├── log_processor.py    # Multi-format parser, Slack parser, stack-trace grouper, noise filter
    ├── models.py           # Strict Pydantic schemas (IncidentReport v1.0, EfficiencyMetrics)
    ├── prompts.py          # Structured SRE system prompt & XML untrusted-data framing
    ├── runbook_rag.py      # Heading-scoped markdown chunker & pure-Python BM25 retriever
    ├── security.py         # Prompt-injection scanner, dangerous command filter, path safety
    ├── verifier.py         # Zero-hallucination quote/command gate & context decision rules
    └── static/             # Accessible UI (Slack + custom .md upload, citation modal, webhook simulator)
└── tests/                  # Automated pytest suite (16 tests)
```

### Quick Start

1. **Install dependencies** (Python 3.10+):
   ```bash
   python -m pip install -r requirements.txt
   ```

2. **Configure environment** (optional — works offline in deterministic fallback mode without a key):
   ```bash
   cp .env.example .env
   # Edit .env and set GEMINI_API_KEY=your_actual_key
   ```

3. **Run the Web Console & API**:
   ```bash
   python -m uvicorn runbook_triage.app:app --app-dir src --reload --port 8000
   ```
   Open `http://127.0.0.1:8000` in your browser. Load **Db Outage (1,012 lines)**, **Bad Deploy (671 lines)**, or **Cache Stampede (549 lines)** and click **Run Incident Triage**.

4. **Run via CLI**:
   ```bash
   PYTHONPATH=src python -m runbook_triage.cli data/incidents/incident_db_outage.log --env production --tier tier-0 --fallback
   ```

5. **Run the Test Suite & Evaluation Benchmark**:
   ```bash
   python -m pytest -v
   PYTHONPATH=src python -m runbook_triage.benchmark
   ```

---

## Automated Evaluation Scorecard

Measured via `python -m runbook_triage.benchmark` across all 4 incident scenarios (`incident_db_outage.log`, `incident_bad_deploy.log`, `incident_cache_stampede.log`, `incident_unknown_kafka.log`) and the adversarial Red-Team gate:

| Metric | Observed Result |
| --- | --- |
| **Scenario Accuracy** | **100.0%** (4/4 matched expected runbook or honest uncovered escalation) |
| **Strict Schema Pass Rate** | **100.0%** (`IncidentReport` v1.0 validated) |
| **Log Noise Reduction** | **97.2%** background spam filtered deterministically |
| **Payload / Token Savings** | **95.6%** byte reduction before LLM invocation |
| **Citation Grounding Rate** | **100.0%** emitted steps verified verbatim |
| **Hallucination Block Rate** | **100.0%** fabricated/unsafe commands blocked in `rejected_steps` |
| **Prompt Injection Defense** | **100.0%** injected directives isolated in `security_flags` |

---

## Evaluation Focus Coverage

- **Code Quality**: Modular `src/runbook_triage/` package, strict Pydantic v2 types, focused functions, docstrings, zero dead code.
- **Security**: `.env` excluded via `.gitignore`; no hardcoded keys; prompt-injection detection on both logs and Slack threads; `<untrusted_log_data>` isolation; path-traversal validation (`safe_resolve_under_dir`); dangerous shell command blocking; XSS-safe DOM rendering via `textContent`.
- **Efficiency**: Pure-Python BM25 (no heavy vector DB); deterministic noise reduction cuts **95.6%** of payload bytes before LLM invocation; SHA-256 LRU cache prevents duplicate API calls.
- **Testing**: 16 `pytest` unit & integration tests + repeatable `benchmark.py` harness + live **Test Hallucination Gate** button in the UI.
- **Accessibility**: Skip-to-content link, semantic landmarks, `<dialog>` citation viewer with `Esc` close, explicit `<label>` bindings, `:focus-visible` outlines, high-contrast palette, `aria-live="polite"` status updates, `@media (prefers-reduced-motion: reduce)`, and text+symbol severity badges.

---

## Assumptions Made

1. **Runbook Format**: SRE runbooks are written in Markdown using `##` headings for steps/sections and fenced code blocks (` ```bash `) for executable commands.
2. **Zero-Hallucination Policy**: Exact verbatim matching of commands and quotes is preferred over paraphrasing; if an LLM paraphrases a command, the verifier intentionally rejects it into `rejected_steps` rather than risking an unsafe production command.
3. **API Availability**: Gemini API keys or network connectivity may be unavailable during grading or outages, so a deterministic rule-based fallback path guarantees a valid schema-compliant report at all times.
4. **Input Bound**: Single-request `raw_logs` payloads are capped at 1.5 MB (`TriageRequest`) and 4,000 characters per line to prevent memory/token exhaustion.
