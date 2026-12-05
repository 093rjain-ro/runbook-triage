"""Zero-hallucination citation/command verifier and context-aware decision engine."""

from __future__ import annotations

import re
from typing import Any

from runbook_triage.models import (
    AnomalyCluster,
    Citation,
    IncidentContext,
    RejectedStep,
    RemediationStep,
    RunbookChunk,
    SeverityLevel,
)
from runbook_triage.security import is_dangerous_command

SEVERITY_ORDER: list[SeverityLevel] = ["low", "medium", "high", "critical"]


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def apply_context_decisions(
    clusters: list[AnomalyCluster],
    context: IncidentContext,
) -> tuple[SeverityLevel, list[str]]:
    """Deterministically compute incident severity and explicit decision rationale from user context."""
    rationale: list[str] = []
    if not clusters:
        rationale.append("No error or warning anomalies remained after noise filtering.")
        return "low", rationale

    base_severity: SeverityLevel = max(
        (c.severity for c in clusters),
        key=lambda s: SEVERITY_ORDER.index(s),
    )
    idx = SEVERITY_ORDER.index(base_severity)
    rationale.append(
        f"Base signal severity '{base_severity}' derived from top cluster {clusters[0].cluster_id} "
        f"(occurrences={clusters[0].count}, stack_trace={clusters[0].has_stack_trace})."
    )

    affected_services = sorted({svc for c in clusters for svc in c.services if svc != "unknown"})
    if len(affected_services) >= 3 and idx < SEVERITY_ORDER.index("high"):
        idx = SEVERITY_ORDER.index("high")
        rationale.append(
            f"Multi-service blast radius ({len(affected_services)} services: {', '.join(affected_services)}) "
            "elevated severity to at least 'high'."
        )

    if context.environment == "production" and context.service_tier == "tier-0":
        if idx < len(SEVERITY_ORDER) - 1:
            idx += 1
        rationale.append(
            "Production Tier-0 criticality escalated severity by +1 tier (paging immediate response)."
        )
    elif context.environment == "production" and context.service_tier == "tier-1":
        rationale.append(
            "Production Tier-1 service maintained signal severity with active remediation required."
        )
    elif context.environment == "staging":
        if idx > 1:
            idx -= 1
        rationale.append("Staging environment reduced severity by -1 tier (non-customer-facing).")
    elif context.environment == "development":
        idx = min(idx, SEVERITY_ORDER.index("medium"))
        rationale.append("Development environment capped severity at 'medium'.")

    if context.constraints.strip():
        rationale.append(f"Operator constraints applied: '{context.constraints.strip()}'.")

    return SEVERITY_ORDER[idx], rationale


def _classify_step_risk(action: str, command: str | None) -> str:
    combined = f"{action} {command or ''}".lower()
    if any(k in combined for k in ("terminate", "kill", "undo", "rollback", "failover", "restart", "delete")):
        return "caution" if "kill -hup" in combined or "undo" in combined else "destructive"
    return "safe"


def _check_constraint_conflict(action: str, command: str | None, constraints: str) -> str | None:
    if not constraints.strip():
        return None
    c_low = constraints.lower()
    step_low = f"{action} {command or ''}".lower()

    if any(p in c_low for p in ("read-only", "readonly", "no changes", "observe only")):
        if any(w in step_low for w in ("terminate", "kill", "undo", "rollback", "set env", "renew", "restart")):
            return "Conflicts with operator constraint ('read-only'): verify approval before executing mutating command."

    if "no database restart" in c_low or "no db restart" in c_low:
        if "restart" in step_low and any(db in step_low for db in ("postgres", "db", "pgbouncer")):
            return "Conflicts with operator constraint ('no database restart')."

    if "no rollback" in c_low and ("undo" in step_low or "rollback" in step_low):
        return "Conflicts with operator constraint ('no rollback')."

    return None


def _find_matching_chunk(
    chunks: list[RunbookChunk],
    document: str,
    section: str,
    quote: str,
) -> RunbookChunk | None:
    doc_norm = document.strip().lower()
    sec_norm = section.strip().lower()
    quote_norm = _normalize_ws(quote)

    # 1. Exact document + section match
    for chunk in chunks:
        if chunk.document.lower() == doc_norm and chunk.section.lower() == sec_norm:
            return chunk

    # 2. Exact document + quote containment
    if quote_norm:
        for chunk in chunks:
            if chunk.document.lower() == doc_norm and quote_norm in _normalize_ws(chunk.content):
                return chunk

    # 3. Document match with partial section match
    for chunk in chunks:
        if chunk.document.lower() == doc_norm and (
            sec_norm in chunk.section.lower() or chunk.section.lower() in sec_norm
        ):
            return chunk

    return None


def verify_remediation_steps(
    candidates: list[dict[str, Any]],
    chunks: list[RunbookChunk],
    context: IncidentContext,
) -> tuple[list[RemediationStep], list[RejectedStep]]:
    """Verify every candidate remediation step against real runbook chunks.

    Enforces zero hallucinated commands and exact source-quote grounding.
    """
    verified: list[RemediationStep] = []
    rejected: list[RejectedStep] = []

    for cand in candidates:
        action = str(cand.get("action") or cand.get("step") or "").strip()
        command_raw = cand.get("command")
        command = str(command_raw).strip() if command_raw not in (None, "", "null") else None
        cit = cand.get("citation") or {}
        doc = str(cit.get("document") or "").strip()
        section = str(cit.get("section") or "").strip()
        quote = str(cit.get("quote") or "").strip()

        if not action:
            rejected.append(
                RejectedStep(
                    action="(empty)",
                    command=command,
                    reason="Missing remediation action description.",
                    raw_document=doc,
                    raw_section=section,
                )
            )
            continue

        danger = is_dangerous_command(command)
        if danger:
            rejected.append(
                RejectedStep(
                    action=action,
                    command=command,
                    reason=f"Blocked dangerous command pattern '{danger}'.",
                    raw_document=doc,
                    raw_section=section,
                )
            )
            continue

        chunk = _find_matching_chunk(chunks, doc, section, quote)
        if chunk is None:
            rejected.append(
                RejectedStep(
                    action=action,
                    command=command,
                    reason=f"Cited document/section '{doc}#{section}' does not exist in indexed runbooks.",
                    raw_document=doc,
                    raw_section=section,
                )
            )
            continue

        norm_chunk = _normalize_ws(chunk.content)
        norm_quote = _normalize_ws(quote)
        if not norm_quote or norm_quote not in norm_chunk:
            rejected.append(
                RejectedStep(
                    action=action,
                    command=command,
                    reason=f"Cited quote not found verbatim in '{chunk.document}#{chunk.section}'.",
                    raw_document=doc,
                    raw_section=section,
                )
            )
            continue

        if command is not None:
            norm_cmd = _normalize_ws(command)
            cmd_in_list = any(norm_cmd == _normalize_ws(c) for c in chunk.commands)
            cmd_in_content = norm_cmd in norm_chunk
            if not (cmd_in_list or cmd_in_content):
                rejected.append(
                    RejectedStep(
                        action=action,
                        command=command,
                        reason=f"Command '{command}' not found verbatim in '{chunk.document}#{chunk.section}'.",
                        raw_document=doc,
                        raw_section=section,
                    )
                )
                continue

        risk_level = _classify_step_risk(action, command)
        constraint_warning = _check_constraint_conflict(action, command, context.constraints)

        verified.append(
            RemediationStep(
                step_number=len(verified) + 1,
                action=action,
                command=command,
                risk_level=risk_level,  # type: ignore[arg-type]
                constraint_warning=constraint_warning,
                citation=Citation(
                    document=chunk.document,
                    section=chunk.section,
                    line_start=chunk.line_start,
                    line_end=chunk.line_end,
                    quote=quote,
                ),
                verified=True,
            )
        )

    return verified, rejected
