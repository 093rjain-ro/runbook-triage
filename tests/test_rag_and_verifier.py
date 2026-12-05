"""Unit tests for markdown chunking, BM25 RAG retrieval, context rules, and citation verification."""

from __future__ import annotations

from pathlib import Path

from runbook_triage.log_processor import filter_and_cluster_logs, parse_logs
from runbook_triage.models import IncidentContext
from runbook_triage.runbook_rag import BM25Retriever, load_runbooks_from_dir
from runbook_triage.security import safe_resolve_under_dir
from runbook_triage.verifier import apply_context_decisions, verify_remediation_steps

RUNBOOKS_DIR = Path(__file__).resolve().parents[1] / "data" / "runbooks"


def test_bm25_ranks_matching_runbook_first() -> None:
    chunks = load_runbooks_from_dir(RUNBOOKS_DIR)
    retriever = BM25Retriever(chunks)

    raw = (
        "2026-12-05T10:15:00Z ERROR [orders-service] sqlalchemy.exc.TimeoutError: "
        "QueuePool limit of size 20 overflow 10 reached\n"
        "2026-12-05T10:15:01Z ERROR [postgres-primary] FATAL: sorry, too many clients already\n"
    )
    records, total = parse_logs(raw)
    clusters, _, _ = filter_and_cluster_logs(records, total)
    results = retriever.retrieve_for_clusters(clusters, top_k=3)

    assert results
    assert results[0].chunk.document == "db-connection-pool.md"


def test_verifier_accepts_verbatim_citation_and_rejects_hallucinations() -> None:
    chunks = load_runbooks_from_dir(RUNBOOKS_DIR)
    ctx = IncidentContext(environment="production", service_tier="tier-1", constraints="no rollback")

    candidates = [
        {
            "action": "Roll back payments-service to previous revision",
            "command": "kubectl rollout undo deployment/payments-service -n production",
            "citation": {
                "document": "bad-deploy-rollback.md",
                "section": "Step 2: Execute Safe Rollback to Previous Revision",
                "quote": "If error rates exceed 2% or pods are in `CrashLoopBackOff` within 15 minutes of deployment, roll back immediately to the last known good revision.",
            },
        },
        {
            "action": "Hallucinated force delete command",
            "command": "kubectl delete deployment payments-service -n production --force",
            "citation": {
                "document": "bad-deploy-rollback.md",
                "section": "Step 2: Execute Safe Rollback to Previous Revision",
                "quote": "If error rates exceed 2% or pods are in `CrashLoopBackOff` within 15 minutes of deployment, roll back immediately to the last known good revision.",
            },
        },
        {
            "action": "Fabricated quote test",
            "command": None,
            "citation": {
                "document": "bad-deploy-rollback.md",
                "section": "Step 1: Inspect Recent Rollout History and Pod Events",
                "quote": "This quote does not exist anywhere in the runbook.",
            },
        },
    ]

    verified, rejected = verify_remediation_steps(candidates, chunks, ctx)
    assert len(verified) == 1
    assert verified[0].verified is True
    assert verified[0].constraint_warning is not None
    assert "no rollback" in verified[0].constraint_warning.lower()

    assert len(rejected) == 2
    assert any("not found verbatim" in r.reason.lower() for r in rejected)


def test_verifier_blocks_dangerous_commands() -> None:
    chunks = load_runbooks_from_dir(RUNBOOKS_DIR)
    ctx = IncidentContext()
    candidates = [
        {
            "action": "Wipe database directory",
            "command": "rm -rf /var/lib/postgresql/data",
            "citation": {
                "document": "db-connection-pool.md",
                "section": "Step 1: Verify Active Database Connections",
                "quote": "Inspect active vs. idle-in-transaction connections before changing pool settings.",
            },
        }
    ]
    verified, rejected = verify_remediation_steps(candidates, chunks, ctx)
    assert verified == []
    assert len(rejected) == 1
    assert "dangerous command" in rejected[0].reason.lower()


def test_context_decision_engine_scales_severity_by_environment_and_tier() -> None:
    raw = "2026-12-05T10:15:00Z ERROR [orders-service] Connection timed out\n" * 3
    records, total = parse_logs(raw)
    clusters, _, _ = filter_and_cluster_logs(records, total)

    prod_sev, prod_rat = apply_context_decisions(clusters, IncidentContext(environment="production", service_tier="tier-0"))
    dev_sev, dev_rat = apply_context_decisions(clusters, IncidentContext(environment="development", service_tier="tier-2"))

    assert prod_sev == "critical"
    assert dev_sev == "medium"
    assert any("Tier-0" in r for r in prod_rat)
    assert any("Development" in r for r in dev_rat)

def test_safe_resolve_rejects_path_traversal() -> None:
    import pytest

    with pytest.raises(ValueError):
        safe_resolve_under_dir(RUNBOOKS_DIR, "../../.env")
