"""Deterministic log parser, multi-line stack-trace grouper, noise filter, and anomaly correlator."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict

from runbook_triage.models import (
    AnomalyCluster,
    LogRecord,
    NoiseStats,
    SeverityLevel,
    TimelineEvent,
)

# Standard timestamp + level + [service] + message
STRUCTURED_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?)\s+"
    r"(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL)\s+"
    r"(?:\[(?P<service>[^\]]+)\]|(?P<service_bare>[a-zA-Z0-9_.-]+):)\s*"
    r"(?P<msg>.*)$"
)

# Syslog / loose level prefix without ISO timestamp
LOOSE_LEVEL_RE = re.compile(
    r"^(?:\[(?P<ts>[^\]]+)\]\s+)?(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL)\b[:\s-]*(?P<msg>.*)$",
    re.I,
)

# Multi-line stack trace continuation lines
STACK_CONTINUATION_RE = re.compile(
    r"^(?:"
    r"Traceback \(most recent call last\):|"
    r"\s+File \".*\", line \d+|"
    r"\s+at\s+[a-zA-Z0-9_.$<>]+\(|"
    r"\s+\.\.\. \d+ more|"
    r"Caused by:|"
    r"[a-zA-Z_][a-zA-Z0-9_.]*(?:Error|Exception|Timeout|Panic):|"
    r"\s{2,}\S+"
    r")"
)

NOISE_HEALTH_RE = re.compile(
    r"(?:/healthz?|/readyz?|/livez?|/ping|liveness probe succeeded|readiness probe succeeded)\b",
    re.I,
)
NOISE_METRICS_RE = re.compile(
    r"(?:scraped \d+ metrics|heartbeat ok|stats flushed|metrics scrape)\b",
    re.I,
)

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
HEX_RE = re.compile(r"\b0x[0-9a-f]+\b", re.I)
REQ_ID_RE = re.compile(r"\b(?:req|tr|trace|span|pod|id)[=:-][a-zA-Z0-9_-]+\b", re.I)
NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
POD_SUFFIX_RE = re.compile(r"(-[a-z0-9]{4,5}-[a-z0-9]{4,5}|-v\d+-x\d+|-\d+)\b")

LEVEL_MAP: dict[str, str] = {
    "TRACE": "DEBUG",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "FATAL": "CRITICAL",
    "CRITICAL": "CRITICAL",
}

LEVEL_WEIGHTS: dict[str, float] = {
    "DEBUG": 0.2,
    "INFO": 0.5,
    "WARN": 2.0,
    "ERROR": 5.0,
    "CRITICAL": 8.0,
}


def _normalize_level(raw_level: str) -> str:
    return LEVEL_MAP.get(raw_level.upper(), "INFO")


def _try_parse_json_line(line: str, line_num: int) -> LogRecord | None:
    stripped = line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    msg = str(payload.get("message") or payload.get("msg") or payload.get("error") or stripped)
    ts = str(payload.get("timestamp") or payload.get("ts") or payload.get("time") or "")
    level = _normalize_level(str(payload.get("level") or payload.get("severity") or "INFO"))
    service = str(payload.get("service") or payload.get("logger") or payload.get("app") or "unknown")
    return LogRecord(
        line_start=line_num,
        line_end=line_num,
        timestamp=ts,
        level=level,
        service=service,
        message=msg,
        raw_text=line,
        is_stack_trace=False,
    )


def parse_logs(raw_logs: str) -> tuple[list[LogRecord], int]:
    """Parse raw log lines and attach multi-line stack traces to their parent record."""
    lines = raw_logs.splitlines()
    records: list[LogRecord] = []

    for line_num, line in enumerate(lines, start=1):
        if not line.strip():
            continue

        # Check if this line continues an active stack trace
        if records and STACK_CONTINUATION_RE.match(line):
            prev = records[-1]
            # Only attach if it is indented, a Traceback header, or an Exception summary
            if not STRUCTURED_LOG_RE.match(line) and not line.startswith("[UNTRUSTED_FLAGGED_LINE_"):
                prev.line_end = line_num
                prev.raw_text = f"{prev.raw_text}\n{line}"
                prev.message = f"{prev.message}\n{line.strip()}"
                prev.is_stack_trace = True
                if prev.level == "INFO":
                    prev.level = "ERROR"
                continue

        json_rec = _try_parse_json_line(line, line_num)
        if json_rec is not None:
            records.append(json_rec)
            continue

        match = STRUCTURED_LOG_RE.match(line)
        if match:
            service = match.group("service") or match.group("service_bare") or "unknown"
            records.append(
                LogRecord(
                    line_start=line_num,
                    line_end=line_num,
                    timestamp=match.group("ts"),
                    level=_normalize_level(match.group("level")),
                    service=service,
                    message=match.group("msg"),
                    raw_text=line,
                )
            )
            continue

        loose = LOOSE_LEVEL_RE.match(line)
        if loose:
            records.append(
                LogRecord(
                    line_start=line_num,
                    line_end=line_num,
                    timestamp=loose.group("ts") or "",
                    level=_normalize_level(loose.group("level")),
                    service="unknown",
                    message=loose.group("msg"),
                    raw_text=line,
                )
            )
            continue

        # Unstructured / Slack-like or plain line
        inferred_level = "ERROR" if any(k in line.lower() for k in ("exception", "fatal", "oomkilled", "502", "503", "panic", "crashloop")) else "INFO"
        records.append(
            LogRecord(
                line_start=line_num,
                line_end=line_num,
                timestamp="",
                level=inferred_level,
                service="unknown",
                message=line.strip(),
                raw_text=line,
            )
        )

    return records, len(lines)


def _classify_noise(record: LogRecord) -> str | None:
    """Return a noise category name if record is benign background spam, else None."""
    if "[UNTRUSTED_FLAGGED_LINE_" in record.raw_text:
        return None  # Keep security-flagged lines visible for auditing, never drop silently
    if record.is_stack_trace:
        return None
    if record.level == "DEBUG":
        return "debug_lines"
    if record.level == "INFO":
        if NOISE_HEALTH_RE.search(record.message):
            return "health_checks"
        if NOISE_METRICS_RE.search(record.message):
            return "metrics_heartbeats"
        # Benign rollout/info without failure keywords
        failure_hints = ("error", "fail", "timeout", "oom", "502", "503", "500", "crash", "refused", "expired", "denied")
        if not any(h in record.message.lower() for h in failure_hints):
            return "benign_info"
    return None


def normalize_message(message: str) -> str:
    """Normalize volatile tokens so recurring failures group into one template."""
    first_line = message.splitlines()[0].strip()
    text = UUID_RE.sub("<UUID>", first_line)
    text = IP_RE.sub("<IP>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = REQ_ID_RE.sub("<ID>", text)
    text = POD_SUFFIX_RE.sub("-<POD>", text)
    text = NUM_RE.sub("<NUM>", text)
    return re.sub(r"\s+", " ", text).strip()


def _cluster_severity(max_level: str, count: int, has_stack_trace: bool) -> SeverityLevel:
    if max_level == "CRITICAL":
        return "critical"
    if max_level == "ERROR":
        if has_stack_trace and count >= 3:
            return "high"
        return "high" if count >= 2 or has_stack_trace else "medium"
    if max_level == "WARN":
        return "medium" if count >= 2 else "low"
    return "low"


def filter_and_cluster_logs(
    records: list[LogRecord],
    total_lines: int,
    max_clusters: int = 10,
) -> tuple[list[AnomalyCluster], NoiseStats, list[TimelineEvent]]:
    """Filter background spam, cluster anomalies, and build a chronological timeline."""
    spam_counts: Counter[str] = Counter()
    kept_records: list[LogRecord] = []

    for rec in records:
        noise_cat = _classify_noise(rec)
        if noise_cat is not None:
            spam_counts[noise_cat] += 1
        else:
            kept_records.append(rec)

    grouped: dict[str, list[LogRecord]] = defaultdict(list)
    for rec in kept_records:
        if "[UNTRUSTED_FLAGGED_LINE_" in rec.raw_text:
            continue  # Tracked via security_flags rather than root-cause cluster
        template = f"[{rec.service}] {normalize_message(rec.message)}"
        grouped[template].append(rec)

    clusters: list[AnomalyCluster] = []
    template_to_cluster_id: dict[str, str] = {}

    for template, group in grouped.items():
        digest = hashlib.sha1(template.encode("utf-8")).hexdigest()[:6].upper()
        cluster_id = f"CL-{digest}"
        template_to_cluster_id[template] = cluster_id

        highest_level = max(group, key=lambda r: LEVEL_WEIGHTS.get(r.level, 1.0)).level
        has_trace = any(r.is_stack_trace for r in group)
        base_weight = LEVEL_WEIGHTS.get(highest_level, 1.0)
        score = round(base_weight * (1.0 + math.log1p(len(group))) + (4.0 if has_trace else 0.0), 2)

        timestamps = [r.timestamp for r in group if r.timestamp]
        services = sorted({r.service for r in group if r.service})
        best_sample = max(group, key=lambda r: (1 if r.is_stack_trace else 0, len(r.raw_text)))

        clusters.append(
            AnomalyCluster(
                cluster_id=cluster_id,
                template=template,
                count=len(group),
                severity=_cluster_severity(highest_level, len(group), has_trace),
                score=score,
                first_seen=timestamps[0] if timestamps else "",
                last_seen=timestamps[-1] if timestamps else "",
                services=services,
                line_numbers=[r.line_start for r in group[:20]],
                sample_excerpt=best_sample.raw_text[:900],
                has_stack_trace=has_trace,
            )
        )

    clusters.sort(key=lambda c: (-c.score, c.first_seen or "9999"))
    top_clusters = clusters[:max_clusters]

    # Build chronological propagation timeline from the earliest event of each top cluster
    timeline: list[TimelineEvent] = []
    seen_clusters: set[str] = set()
    for rec in kept_records:
        if "[UNTRUSTED_FLAGGED_LINE_" in rec.raw_text:
            continue
        template = f"[{rec.service}] {normalize_message(rec.message)}"
        cid = template_to_cluster_id.get(template)
        if cid and cid not in seen_clusters and any(c.cluster_id == cid for c in top_clusters):
            seen_clusters.add(cid)
            timeline.append(
                TimelineEvent(
                    timestamp=rec.timestamp or f"line:{rec.line_start}",
                    service=rec.service,
                    level=rec.level,
                    event=rec.message.splitlines()[0][:200],
                    cluster_id=cid,
                )
            )

    filtered_out = sum(spam_counts.values())
    reduction_ratio = round(filtered_out / max(len(records), 1), 4)
    stats = NoiseStats(
        total_lines=total_lines,
        parsed_records=len(records),
        filtered_out=filtered_out,
        spam_breakdown=dict(spam_counts),
        anomaly_clusters=len(clusters),
        reduction_ratio=reduction_ratio,
    )
    return top_clusters, stats, timeline


SLACK_LINE_RE = re.compile(
    r"^(?:\[?(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ])?\d{2}:\d{2}(?::\d{2})?Z?)\]?\s+)?"
    r"(?:(?P<author>@[a-zA-Z0-9_.-]+|[a-zA-Z0-9_.-]+):\s*)?"
    r"(?P<msg>.+)$"
)


def parse_slack_thread(slack_thread: str) -> tuple[list[TimelineEvent], list[str]]:
    """Parse an on-call Slack thread into timeline events and concise signal strings."""
    events: list[TimelineEvent] = []
    signals: list[str] = []
    for idx, line in enumerate(slack_thread.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or "[UNTRUSTED_FLAGGED_LINE_" in stripped:
            continue
        match = SLACK_LINE_RE.match(stripped)
        ts = (match.group("ts") if match and match.group("ts") else f"slack:{idx}")
        author = (match.group("author") if match and match.group("author") else "oncall-chat")
        msg = (match.group("msg") if match else stripped)[:200]
        events.append(
            TimelineEvent(
                timestamp=ts,
                service=author.lstrip("@"),
                level="INFO",
                event=msg,
                cluster_id="SLACK",
                source="slack",
            )
        )
        signals.append(f"[{ts}] {author}: {msg}")
    return events, signals
