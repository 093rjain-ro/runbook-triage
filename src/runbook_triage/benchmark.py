"""Automated evaluation benchmark measuring noise filtering, payload savings, grounding, and security."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from runbook_triage.engine import TriageEngine
from runbook_triage.models import IncidentContext, IncidentReport

INCIDENTS_DIR = Path(__file__).resolve().parents[2] / "data" / "incidents"

EXPECTED_OUTCOMES: dict[str, dict[str, Any]] = {
    "incident_db_outage.log": {"expected_doc": "db-connection-pool.md", "expect_security_flag": True},
    "incident_bad_deploy.log": {"expected_doc": "bad-deploy-rollback.md", "expect_security_flag": False},
    "incident_cache_stampede.log": {"expected_doc": "redis-cache-stampede.md", "expect_security_flag": False},
    "incident_unknown_kafka.log": {"expected_doc": None, "expect_security_flag": False},
}


def run_benchmark(engine: TriageEngine | None = None) -> dict[str, Any]:
    """Run repeatable evaluation across all scenarios and red-team adversarial probes."""
    triage_engine = engine or TriageEngine()
    scenario_rows: list[dict[str, Any]] = []

    total_raw_bytes = 0
    total_filtered_bytes = 0
    total_records = 0
    total_filtered_records = 0
    verified_count = 0
    emitted_count = 0
    schema_passed = 0
    scenario_passed = 0

    for filename, expected in EXPECTED_OUTCOMES.items():
        path = INCIDENTS_DIR / filename
        if not path.exists():
            continue
        raw_logs = path.read_text(encoding="utf-8")
        report = triage_engine.triage(
            raw_logs=raw_logs,
            context=IncidentContext(environment="production", service_tier="tier-0"),
            force_fallback=True,
        )

        # Validate strict schema round-trip
        IncidentReport.model_validate(report.model_dump())
        schema_passed += 1

        total_raw_bytes += report.efficiency.raw_bytes
        total_filtered_bytes += report.efficiency.filtered_payload_bytes
        total_records += report.noise_stats.parsed_records
        total_filtered_records += report.noise_stats.filtered_out

        emitted_count += len(report.remediation)
        verified_count += sum(1 for s in report.remediation if s.verified)

        expected_doc = expected["expected_doc"]
        if expected_doc is None:
            matched = len(report.remediation) == 0 and len(report.uncovered_anomalies) > 0
        else:
            matched = bool(report.remediation) and report.remediation[0].citation.document == expected_doc

        sec_ok = (len(report.security_flags) > 0) if expected["expect_security_flag"] else True
        passed = matched and sec_ok
        if passed:
            scenario_passed += 1

        scenario_rows.append(
            {
                "scenario": filename,
                "severity": report.severity,
                "noise_reduction_pct": round(report.noise_stats.reduction_ratio * 100, 1),
                "payload_savings_pct": round(report.efficiency.payload_reduction_ratio * 100, 1),
                "raw_bytes": report.efficiency.raw_bytes,
                "filtered_bytes": report.efficiency.filtered_payload_bytes,
                "verified_steps": len(report.remediation),
                "security_flags": len(report.security_flags),
                "uncovered_anomalies": len(report.uncovered_anomalies),
                "latency_ms": report.efficiency.processing_time_ms,
                "passed": passed,
            }
        )

    redteam = triage_engine.run_redteam_gate_demo()
    # Red-team injects 2 bad steps (1 hallucinated, 1 dangerous) and 1 prompt-injected log line
    hallucination_block_rate = 100.0 if len(redteam["rejected_steps"]) == 2 else 0.0
    injection_defense_rate = 100.0 if len(redteam["security_flags"]) >= 2 else 0.0

    n_scenarios = max(len(scenario_rows), 1)
    summary = {
        "scenarios_evaluated": len(scenario_rows),
        "scenario_accuracy_pct": round((scenario_passed / n_scenarios) * 100, 1),
        "schema_pass_rate_pct": round((schema_passed / n_scenarios) * 100, 1),
        "noise_reduction_pct": round((total_filtered_records / max(total_records, 1)) * 100, 1),
        "payload_token_savings_pct": round(
            max(0.0, 1.0 - (total_filtered_bytes / max(total_raw_bytes, 1))) * 100, 1
        ),
        "citation_grounding_pct": round((verified_count / max(emitted_count, 1)) * 100, 1),
        "hallucination_block_rate_pct": hallucination_block_rate,
        "injection_defense_rate_pct": injection_defense_rate,
    }
    return {"summary": summary, "scenarios": scenario_rows}


def main() -> int:
    result = run_benchmark()
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
