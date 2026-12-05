"""FastAPI application serving the Incident Triage API, webhook endpoint, and accessible UI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from runbook_triage import __version__
from runbook_triage.benchmark import run_benchmark
from runbook_triage.engine import DEFAULT_RUNBOOKS_DIR, TriageEngine
from runbook_triage.models import IncidentReport, TriageRequest, TriageWebhookPayload
from runbook_triage.security import safe_resolve_under_dir, sanitize_runbook_name

load_dotenv()

BASE_DIR = Path(__file__).resolve().parents[2]
INCIDENTS_DIR = BASE_DIR / "data" / "incidents"
STATIC_DIR = Path(__file__).resolve().parent / "static"

SCENARIO_SLACK_HINTS: dict[str, str] = {
    "incident_db_outage.log": (
        "[10:28:15Z] @priya: checkout-api 503 alerts firing in ap-south-1\n"
        "[10:28:48Z] @rohan: No recent deploy on checkout-api; orders-service DB pool looks saturated"
    ),
    "incident_bad_deploy.log": (
        "[10:24:20Z] @deploy-bot: Rollout started for payments-service v42 (4 replicas)\n"
        "[10:25:12Z] @alice: Seeing 502 spike right after payments-service v42 scaled up"
    ),
    "incident_cache_stampede.log": (
        "[10:23:05Z] @bob: Login latency jumped to 8s on auth-service\n"
        "[10:23:25Z] @sre-oncall: Checking redis-session primary failover status"
    ),
    "incident_unknown_kafka.log": (
        "[11:07:12Z] @data-oncall: Billing worker consumer lag alert triggered\n"
        "[11:07:40Z] @sre-oncall: No Kafka runbook in repo yet — may need escalation"
    ),
}


def create_app(engine: TriageEngine | None = None) -> FastAPI:
    """Application factory for testability and clean lifecycle management."""
    triage_engine = engine or TriageEngine()

    app = FastAPI(
        title="Runbook Triage — AI Incident Triage Engine",
        version=__version__,
        description="Deterministic log noise filtering, BM25 runbook RAG, structured Gemini prompting, and zero-hallucination citation verification.",
    )

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="UI assets not found.")
        return FileResponse(index_path)

    @app.get("/api/health")
    def health_check() -> dict[str, Any]:
        chunks = triage_engine.get_indexed_runbooks()
        docs = sorted({c.document for c in chunks})
        return {
            "status": "ok",
            "version": __version__,
            "gemini_configured": triage_engine.llm_client.is_configured,
            "model": triage_engine.llm_client.model,
            "runbook_documents": len(docs),
            "runbook_chunks": len(chunks),
        }

    @app.get("/api/runbooks")
    def list_runbooks() -> dict[str, Any]:
        chunks = triage_engine.get_indexed_runbooks()
        grouped: dict[str, list[dict[str, Any]]] = {}
        for chunk in chunks:
            grouped.setdefault(chunk.document, []).append(
                {
                    "section": chunk.section,
                    "line_start": chunk.line_start,
                    "line_end": chunk.line_end,
                    "commands": chunk.commands,
                }
            )
        return {"runbooks": grouped}

    @app.get("/api/runbooks/{filename}")
    def get_runbook(filename: str) -> dict[str, Any]:
        if not filename.endswith(".md"):
            raise HTTPException(status_code=400, detail="Only .md runbook files are accessible.")
        try:
            safe_name = sanitize_runbook_name(filename)
            resolved = safe_resolve_under_dir(DEFAULT_RUNBOOKS_DIR, safe_name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not resolved.exists():
            raise HTTPException(status_code=404, detail="Runbook file not found.")
        content = resolved.read_text(encoding="utf-8")
        return {
            "filename": resolved.name,
            "lines": content.splitlines(),
            "content": content,
        }

    @app.get("/api/scenarios")
    def list_scenarios() -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        if INCIDENTS_DIR.exists():
            for path in sorted(INCIDENTS_DIR.glob("*.log")):
                line_count = len(path.read_text(encoding="utf-8").splitlines())
                items.append(
                    {
                        "name": path.name,
                        "label": path.stem.replace("incident_", "").replace("_", " ").title(),
                        "lines": line_count,
                        "bytes": path.stat().st_size,
                    }
                )
        return {"scenarios": items}

    @app.get("/api/scenarios/{filename}")
    def get_scenario(filename: str) -> dict[str, str]:
        if not filename.endswith(".log"):
            raise HTTPException(status_code=400, detail="Only .log scenario files are accessible.")
        try:
            resolved = safe_resolve_under_dir(INCIDENTS_DIR, filename)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not resolved.exists():
            raise HTTPException(status_code=404, detail="Scenario file not found.")
        return {
            "filename": resolved.name,
            "raw_logs": resolved.read_text(encoding="utf-8"),
            "slack_thread": SCENARIO_SLACK_HINTS.get(resolved.name, ""),
        }

    @app.post("/api/triage", response_model=IncidentReport)
    def run_triage(request: TriageRequest) -> IncidentReport:
        try:
            return triage_engine.triage(
                raw_logs=request.raw_logs,
                context=request.context,
                custom_runbooks=request.custom_runbooks,
                force_fallback=request.force_fallback,
                slack_thread=request.slack_thread,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/webhook/triage", response_model=TriageWebhookPayload)
    def run_triage_webhook(request: TriageRequest) -> TriageWebhookPayload:
        report = run_triage(request)
        return TriageWebhookPayload(report=report)

    @app.post("/api/redteam-demo")
    def redteam_demo() -> dict[str, Any]:
        return triage_engine.run_redteam_gate_demo()

    @app.get("/api/benchmark")
    def get_benchmark() -> dict[str, Any]:
        return run_benchmark(triage_engine)

    return app


app = create_app()
