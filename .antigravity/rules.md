# Runbook Triage — Antigravity Workspace Rules

- Keep all repository work on the single `main` branch (`git branch -a` must show only `main`).
- Keep total repository size under 10 MB; never commit `.env`, `.db`, `node_modules/`, or large binaries.
- Never hardcode or commit API keys; always read `GEMINI_API_KEY` from `.env` / environment variables.
- Preserve the zero-hallucination invariant: all remediation commands and quotes in `IncidentReport.remediation` must pass `verify_remediation_steps()` in `src/runbook_triage/verifier.py`.
- After any code edit, run `python -m pytest -v` and confirm all tests pass.
