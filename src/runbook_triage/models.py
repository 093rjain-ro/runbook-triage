"""Strict Pydantic data models for incident triage inputs, outputs, and verification."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field, field_validator


SeverityLevel = Literal["low", "medium", "high", "critical"]


class IncidentContext(BaseModel):
    """Operator and environment context that drives logical triage decisions."""

    environment: Literal["production", "staging", "development"] = Field(
        default="production",
        description="Target deployment environment where logs originated.",
    )
    service_tier: Literal["tier-0", "tier-1", "tier-2"] = Field(
        default="tier-1",
        description="Business criticality of the affected primary service.",
    )
    oncall_role: str = Field(
        default="SRE",
        max_length=64,
        description="Role of the operator responding to the incident.",
    )
    constraints: str = Field(
        default="",
        max_length=500,
        description="Operational constraints (e.g., 'no database restart', 'read-only window').",
    )


class LogRecord(BaseModel):
    """Single parsed log event (possibly spanning multiple raw lines for stack traces)."""

    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    timestamp: str = ""
    level: str = "INFO"
    service: str = "unknown"
    message: str
    raw_text: str
    is_stack_trace: bool = False


class AnomalyCluster(BaseModel):
    """Cluster of normalized log records representing one distinct failure signal."""

    cluster_id: str
    template: str
    count: int = Field(ge=1)
    severity: SeverityLevel
    score: float = Field(ge=0.0)
    first_seen: str = ""
    last_seen: str = ""
    services: list[str] = Field(default_factory=list)
    line_numbers: list[int] = Field(default_factory=list)
    sample_excerpt: str
    has_stack_trace: bool = False


class NoiseStats(BaseModel):
    """Quantified noise-reduction telemetry."""

    total_lines: int = Field(ge=0)
    parsed_records: int = Field(ge=0)
    filtered_out: int = Field(ge=0)
    spam_breakdown: dict[str, int] = Field(default_factory=dict)
    anomaly_clusters: int = Field(ge=0)
    reduction_ratio: float = Field(ge=0.0, le=1.0)


class LogEvidence(BaseModel):
    """Exact log line evidence supporting the diagnosed root cause."""

    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    service: str
    level: str
    excerpt: str


class RootCause(BaseModel):
    """Root cause diagnosis anchored to log evidence."""

    summary: str
    primary_service: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[LogEvidence] = Field(default_factory=list)


class TimelineEvent(BaseModel):
    """Chronological event in the incident propagation timeline."""

    timestamp: str
    service: str
    level: str
    event: str
    cluster_id: str
    source: Literal["log", "slack"] = "log"


class EfficiencyMetrics(BaseModel):
    """Payload-reduction and latency telemetry proving resource efficiency."""

    raw_bytes: int = Field(ge=0)
    filtered_payload_bytes: int = Field(ge=0)
    payload_reduction_ratio: float = Field(ge=0.0, le=1.0)
    processing_time_ms: float = Field(ge=0.0)


class RunbookChunk(BaseModel):
    """Indexed section of a markdown runbook with line bounds for exact citation."""

    chunk_id: str
    document: str
    section: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    content: str
    commands: list[str] = Field(default_factory=list)


class RetrievedChunk(BaseModel):
    """Runbook chunk paired with its BM25 retrieval score."""

    chunk: RunbookChunk
    score: float = Field(ge=0.0)


class Citation(BaseModel):
    """Exact verifiable source reference in a runbook document."""

    document: str
    section: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    quote: str


class RemediationStep(BaseModel):
    """Actionable remediation instruction verified against a real runbook."""

    step_number: int = Field(ge=1)
    action: str
    command: str | None = None
    risk_level: Literal["safe", "caution", "destructive"] = "safe"
    constraint_warning: str | None = None
    citation: Citation
    verified: bool = True


class RejectedStep(BaseModel):
    """Candidate remediation step dropped by the zero-hallucination verifier."""

    action: str
    command: str | None = None
    reason: str
    raw_document: str = ""
    raw_section: str = ""


class SecurityFlag(BaseModel):
    """Detected prompt injection or adversarial payload inside untrusted logs."""

    line_number: int = Field(ge=1)
    category: Literal["prompt_injection", "dangerous_command_injection", "oversized_line"]
    pattern_matched: str
    excerpt: str
    action_taken: str = "Isolated as untrusted data; excluded from LLM instructions."


class IncidentReport(BaseModel):
    """Strict webhook-ready JSON incident report schema (v1.0)."""

    schema_version: Literal["1.0"] = "1.0"
    incident_id: str
    generated_at: str
    mode: Literal["gemini", "deterministic_fallback"]
    context_applied: IncidentContext
    severity: SeverityLevel
    decision_rationale: list[str] = Field(default_factory=list)
    root_cause: RootCause
    timeline: list[TimelineEvent] = Field(default_factory=list)
    noise_stats: NoiseStats
    anomaly_clusters: list[AnomalyCluster] = Field(default_factory=list)
    remediation: list[RemediationStep] = Field(default_factory=list)
    rejected_steps: list[RejectedStep] = Field(default_factory=list)
    uncovered_anomalies: list[str] = Field(default_factory=list)
    security_flags: list[SecurityFlag] = Field(default_factory=list)
    slack_signals: list[str] = Field(default_factory=list)
    efficiency: EfficiencyMetrics = Field(
        default_factory=lambda: EfficiencyMetrics(
            raw_bytes=0,
            filtered_payload_bytes=0,
            payload_reduction_ratio=0.0,
            processing_time_ms=0.0,
        )
    )
    cached: bool = False


class TriageRequest(BaseModel):
    """API request payload for incident triage."""

    raw_logs: str = Field(..., min_length=1, max_length=1_500_000)
    slack_thread: str = Field(
        default="",
        max_length=100_000,
        description="Optional Slack / on-call chat thread to correlate with system logs.",
    )
    context: IncidentContext = Field(default_factory=IncidentContext)
    custom_runbooks: dict[str, str] | None = Field(
        default=None,
        description="Optional map of filename -> markdown content to augment or override repository runbooks.",
    )
    force_fallback: bool = Field(
        default=False,
        description="Run deterministic triage without calling Gemini API.",
    )

    @field_validator("raw_logs")
    @classmethod
    def check_logs_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("raw_logs must contain non-whitespace log content.")
        return value


class TriageWebhookPayload(BaseModel):
    """Outbound webhook envelope conforming to downstream incident integrations."""

    event_type: Literal["incident.triaged"] = "incident.triaged"
    report: IncidentReport
