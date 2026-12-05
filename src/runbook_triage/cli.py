"""CLI entrypoint for running Runbook Triage on log files and outputting strict JSON."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dotenv import load_dotenv

from runbook_triage.engine import TriageEngine
from runbook_triage.models import IncidentContext


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Runbook Triage CLI — SRE Incident Triage Engine")
    parser.add_argument("log_file", type=Path, help="Path to raw system log file")
    parser.add_argument("--env", dest="environment", choices=["production", "staging", "development"], default="production")
    parser.add_argument("--tier", dest="service_tier", choices=["tier-0", "tier-1", "tier-2"], default="tier-1")
    parser.add_argument("--role", dest="oncall_role", default="SRE")
    parser.add_argument("--constraints", default="")
    parser.add_argument("--slack", type=Path, default=None, help="Optional Slack thread text file")
    parser.add_argument("--fallback", action="store_true", help="Force deterministic fallback without calling Gemini")
    args = parser.parse_args(argv)

    if not args.log_file.exists():
        print(f"Error: log file not found: {args.log_file}", file=sys.stderr)
        return 1

    raw_logs = args.log_file.read_text(encoding="utf-8")
    slack_text = args.slack.read_text(encoding="utf-8") if args.slack and args.slack.exists() else ""
    context = IncidentContext(
        environment=args.environment,
        service_tier=args.service_tier,
        oncall_role=args.oncall_role,
        constraints=args.constraints,
    )
    engine = TriageEngine()
    report = engine.triage(raw_logs=raw_logs, context=context, force_fallback=args.fallback, slack_thread=slack_text)
    print(report.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
