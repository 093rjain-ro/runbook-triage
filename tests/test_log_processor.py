"""Unit tests for log parsing, stack-trace grouping, noise filtering, and anomaly clustering."""

from __future__ import annotations

from runbook_triage.log_processor import filter_and_cluster_logs, parse_logs


def test_multiline_stack_trace_is_grouped_into_single_record() -> None:
    raw = (
        "2026-12-05T10:15:00Z ERROR [orders-service] sqlalchemy.exc.TimeoutError: QueuePool limit reached\n"
        "Traceback (most recent call last):\n"
        '  File "/app/db.py", line 42, in connect\n'
        "    return pool.get()\n"
        "sqlalchemy.exc.TimeoutError: QueuePool limit reached\n"
        "2026-12-05T10:15:02Z INFO [ingress-nginx] GET /healthz 200 OK\n"
    )
    records, total_lines = parse_logs(raw)
    assert total_lines == 6
    assert len(records) == 2
    assert records[0].is_stack_trace is True
    assert records[0].line_start == 1
    assert records[0].line_end == 5
    assert "Traceback" in records[0].raw_text


def test_noise_filter_drops_spam_and_preserves_anomalies() -> None:
    lines = [
        "2026-12-05T10:00:00Z INFO [ingress-nginx] GET /healthz 200 OK latency=1ms",
        "2026-12-05T10:00:01Z DEBUG [pgbouncer] pool=prod active=2 idle=18",
        "2026-12-05T10:00:02Z INFO [prometheus] scraped 120 metrics in 8ms",
        "2026-12-05T10:00:03Z ERROR [checkout-api] HTTP 503 Service Unavailable request_id=req-101 ip=10.0.0.12",
        "2026-12-05T10:00:04Z ERROR [checkout-api] HTTP 503 Service Unavailable request_id=req-202 ip=10.0.0.99",
    ]
    records, total_lines = parse_logs("\n".join(lines))
    clusters, stats, timeline = filter_and_cluster_logs(records, total_lines=total_lines)

    assert stats.filtered_out == 3
    assert stats.anomaly_clusters == 1
    assert clusters[0].count == 2
    assert clusters[0].services == ["checkout-api"]
    assert "<IP>" in clusters[0].template
    assert len(timeline) == 1


def test_json_log_lines_are_parsed_correctly() -> None:
    raw = (
        '{"timestamp":"2026-12-05T11:00:00Z","level":"INFO","service":"edge","message":"GET /readyz 200 OK"}\n'
        '{"timestamp":"2026-12-05T11:00:05Z","level":"CRITICAL","service":"redis-session","message":"OOM command not allowed"}\n'
    )
    records, _ = parse_logs(raw)
    clusters, stats, _ = filter_and_cluster_logs(records, total_lines=2)
    assert stats.filtered_out == 1
    assert len(clusters) == 1
    assert clusters[0].severity == "critical"
    assert clusters[0].services == ["redis-session"]
