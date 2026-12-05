"""End-to-end Incident Triage Engine orchestrating parsing, RAG, Gemini, verification, and fallback."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from runbook_triage.llm_client import GeminiTriageClient
from runbook_triage.log_processor import filter_and_cluster_logs, parse_logs
from runbook_triage.models import (
    AnomalyCluster,
    IncidentContext,
    IncidentReport,
    LogEvidence,
    RetrievedChunk,
    RootCause,
    RunbookChunk,
)
from runbook_triage.runbook_rag import BM25Retriever, load_runbooks_from_dir
from runbook_triage.security import scan_logs_for_security_flags
from runbook_triage.verifier import apply_context_decisions, verify_remediation_steps

DEFAULT_RUNBOOKS_DIR = Path(__file__).resolve().parents[2] / "data" / "runbooks"


def _build_deterministic_candidates(
    clusters: list[AnomalyCluster],
    retrieved: list[RetrievedChunk],
) -> tuple[RootCause, list[dict[str, Any]], list[str]]:
    """Build deterministic root cause, cited remediation candidates, and uncovered anomalies."""
    if not clusters:
        root_cause = RootCause(
            summary="No critical or warning anomalies detected after noise filtering.",
            primary_service="none",
            confidence=0.95,
            evidence=[],
        )
        return root_cause, [], []

    top = clusters[0]
    primary_service = top.services[0] if top.services else "unknown"
    evidence = [
        LogEvidence(
            line_start=c.line_numbers[0] if c.line_numbers else 1,
            line_end=c.line_numbers[0] if c.line_numbers else 1,
            service=c.services[0] if c.services else "unknown",
            level=c.severity.upper(),
            excerpt=c.sample_excerpt[:320],
        )
        for c in clusters[:3]
    ]

    summary = (
        f"Primary failure detected in '{primary_service}' ({top.count} occurrence(s)): "
        f"{top.template}. Correlated across {len(clusters)} anomaly cluster(s)."
    )
    confidence = round(min(0.92, 0.55 + 0.08 * min(top.count, 4) + (0.1 if top.has_stack_trace else 0.0)), 2)
    root_cause = RootCause(
        summary=summary,
        primary_service=primary_service,
        confidence=confidence,
        evidence=evidence,
    )

    candidates: list[dict[str, Any]] = []
    # Pick actionable step chunks from the highest-scoring matching runbook document
    if retrieved:
        primary_doc = retrieved[0].chunk.document
        step_chunks = [
            r.chunk
            for r in retrieved
            if r.chunk.document == primary_doc and (r.chunk.commands or r.chunk.section.lower().startswith("step"))
        ]
        # Preserve runbook step order by line_start
        step_chunks.sort(key=lambda ch: ch.line_start)
        for chunk in step_chunks[:4]:
            non_heading_lines = [
                ln.strip()
                for ln in chunk.content.splitlines()
                if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("```")
            ]
            quote = non_heading_lines[0] if non_heading_lines else chunk.section
            action = non_heading_lines[0] if non_heading_lines else f"Follow {chunk.section}"
            cmd = chunk.commands[0] if chunk.commands else None
            candidates.append(
                {
                    "action": action,
                    "command": cmd,
                    "citation": {
                        "document": chunk.document,
                        "section": chunk.section,
                        "quote": quote,
                    },
                }
            )

    uncovered: list[str] = []
    if not retrieved or retrieved[0].score < 1.0:
        uncovered.append(f"{top.cluster_id}: {top.template} (insufficient runbook match; escalate to on-call owner)")

    return root_cause, candidates, uncovered


class TriageEngine:
    """Main orchestrator with LRU caching, Gemini integration, and deterministic fallback."""

    def __init__(
        self,
        runbooks_dir: Path | None = None,
        llm_client: GeminiTriageClient | None = None,
        cache_size: int = 32,
    ) -> None:
        self.runbooks_dir = runbooks_dir or DEFAULT_RUNBOOKS_DIR
        self.llm_client = llm_client or GeminiTriageClient()
        self.cache_size = cache_size
        self._cache: OrderedDict[str, IncidentReport] = OrderedDict()

    def _cache_key(
        self,
        raw_logs: str,
        context: IncidentContext,
        custom_runbooks: dict[str, str] | None,
        force_fallback: bool,
    ) -> str:
        payload = json.dumps(
            {
                "raw_logs": raw_logs,
                "context": context.model_dump(),
                "custom_runbooks": custom_runbooks or {},
                "force_fallback": force_fallback,
            },
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def get_indexed_runbooks(self, custom_runbooks: dict[str, str] | None = None) -> list[RunbookChunk]:
        """Return all indexed runbook chunks."""
        return load_runbooks_from_dir(self.runbooks_dir, custom_runbooks=custom_runbooks)

    def triage(
        self,
        raw_logs: str,
        context: IncidentContext | None = None,
        custom_runbooks: dict[str, str] | None = None,
        force_fallback: bool = False,
    ) -> IncidentReport:
        """Execute the full incident triage pipeline and return a verified IncidentReport."""
        ctx = context or IncidentContext()
        key = self._cache_key(raw_logs, ctx, custom_runbooks, force_fallback)
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key].model_copy(update={"cached": True})

        # 1. Security scan & prompt-injection isolation
        sanitized_logs, security_flags = scan_logs_for_security_flags(raw_logs)

        # 2. Parse logs & group multi-line stack traces
        records, total_lines = parse_logs(sanitized_logs)

        # 3. Deterministic noise filter & clustering
        clusters, noise_stats, timeline = filter_and_cluster_logs(records, total_lines=total_lines)

        # 4. Context-aware decision rules
        severity, rationale = apply_context_decisions(clusters, ctx)

        # 5. Load & retrieve runbook chunks via BM25
        chunks = load_runbooks_from_dir(self.runbooks_dir, custom_runbooks=custom_runbooks)
        retriever = BM25Retriever(chunks)
        retrieved = retriever.retrieve_for_clusters(clusters, top_k=6)

        # 6. Build deterministic baseline evidence
        det_root_cause, det_candidates, det_uncovered = _build_deterministic_candidates(clusters, retrieved)

        mode: str = "deterministic_fallback"
        root_cause = det_root_cause
        candidate_steps = det_candidates
        uncovered = det_uncovered

        if not force_fallback and self.llm_client.is_configured and clusters:
            try:
                llm_out = self.llm_client.generate_triage(ctx, clusters, timeline, retrieved)
                mode = "gemini"
                root_cause = RootCause(
                    summary=llm_out.root_cause.summary,
                    primary_service=llm_out.root_cause.primary_service,
                    confidence=llm_out.root_cause.confidence,
                    evidence=det_root_cause.evidence,
                )
                candidate_steps = [step.model_dump() for step in llm_out.remediation]
                uncovered = llm_out.uncovered_anomalies
            except Exception as exc:
                rationale.append(
                    f"Gemini API unavailable or returned invalid schema ({type(exc).__name__}); "
                    "used deterministic rule-based fallback."
                )
        elif force_fallback:
            rationale.append("Executed in deterministic fallback mode by request.")
        elif not self.llm_client.is_configured:
            rationale.append("GEMINI_API_KEY not set; executed in deterministic fallback mode.")

        # 7. Zero-hallucination verification gate (applied to BOTH Gemini and fallback outputs)
        verified_steps, rejected_steps = verify_remediation_steps(candidate_steps, chunks, ctx)

        if rejected_steps:
            rationale.append(
                f"Citation verifier rejected {len(rejected_steps)} ungrounded/hallucinated remediation step(s)."
            )
            # If Gemini produced steps that were all rejected, recover safe deterministic steps
            if mode == "gemini" and not verified_steps and det_candidates:
                fallback_verified, _ = verify_remediation_steps(det_candidates, chunks, ctx)
                verified_steps = fallback_verified
                rationale.append("Recovered verified steps from deterministic runbook match.")

        if not verified_steps and clusters and not uncovered:
            uncovered.append(f"{clusters[0].cluster_id}: No verified runbook remediation steps available; escalate.")

        now = datetime.now(timezone.utc)
        incident_id = f"INC-{now.strftime('%Y%m%d')}-{key[:6].upper()}"

        report = IncidentReport(
            schema_version="1.0",
            incident_id=incident_id,
            generated_at=now.isoformat(),
            mode=mode,  # type: ignore[arg-type]
            context_applied=ctx,
            severity=severity,
            decision_rationale=rationale,
            root_cause=root_cause,
            timeline=timeline,
            noise_stats=noise_stats,
            anomaly_clusters=clusters,
            remediation=verified_steps,
            rejected_steps=rejected_steps,
            uncovered_anomalies=uncovered,
            security_flags=security_flags,
            cached=False,
        )

        self._cache[key] = report
        if len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)

        return report
