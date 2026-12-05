"""Gemini API client with JSON repair, strict validation, and zero key exposure."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from pydantic import BaseModel, Field

from runbook_triage.models import AnomalyCluster, IncidentContext, RetrievedChunk, TimelineEvent
from runbook_triage.prompts import TRIAGE_SYSTEM_PROMPT, build_triage_user_prompt


class _LLMCitation(BaseModel):
    document: str
    section: str
    quote: str


class _LLMRemediation(BaseModel):
    action: str
    command: str | None = None
    citation: _LLMCitation


class _LLMRootCause(BaseModel):
    summary: str
    primary_service: str
    confidence: float = Field(ge=0.0, le=1.0)


class LLMTriageOutput(BaseModel):
    """Schema expected directly from the Gemini structured response."""

    root_cause: _LLMRootCause
    remediation: list[_LLMRemediation] = Field(default_factory=list)
    uncovered_anomalies: list[str] = Field(default_factory=list)


def repair_and_parse_json(raw_text: str) -> dict[str, Any]:
    """Strip markdown fences and trailing commas before parsing JSON."""
    text = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", text, re.I)
    if fence_match:
        text = fence_match.group(1).strip()

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        text = text[start : end + 1]

    # Remove trailing commas before } or ]
    text = re.sub(r",\s*([}\]])", r"\1", text)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Expected top-level JSON object.")
    return parsed


class GeminiTriageClient:
    """Thin wrapper around google-genai for structured JSON incident triage."""

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        self.api_key = (api_key or os.getenv("GEMINI_API_KEY") or "").strip()
        self.model = (model or os.getenv("GEMINI_MODEL") or "gemini-2.5-flash").strip()

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key != "your_gemini_api_key_here")

    def generate_triage(
        self,
        context: IncidentContext,
        clusters: list[AnomalyCluster],
        timeline: list[TimelineEvent],
        retrieved: list[RetrievedChunk],
        slack_signals: list[str] | None = None,
    ) -> LLMTriageOutput:
        """Call Gemini and validate structured JSON output with one repair pass."""
        if not self.is_configured:
            raise RuntimeError("GEMINI_API_KEY is not configured.")

        from google import genai
        from google.genai import types

        client = genai.Client(api_key=self.api_key)
        user_prompt = build_triage_user_prompt(
            context, clusters, timeline, retrieved, slack_signals=slack_signals
        )

        config = types.GenerateContentConfig(
            system_instruction=TRIAGE_SYSTEM_PROMPT,
            temperature=0.1,
            response_mime_type="application/json",
        )

        response = client.models.generate_content(
            model=self.model,
            contents=user_prompt,
            config=config,
        )
        raw_text = response.text or ""

        try:
            data = repair_and_parse_json(raw_text)
            return LLMTriageOutput.model_validate(data)
        except Exception as first_err:
            # One deterministic repair retry asking Gemini to fix only JSON syntax/schema
            repair_prompt = (
                f"Fix the following malformed JSON so it matches the required schema.\n"
                f"Validation error: {type(first_err).__name__}\n"
                f"Broken output:\n{raw_text[:4000]}"
            )
            repair_resp = client.models.generate_content(
                model=self.model,
                contents=repair_prompt,
                config=config,
            )
            repaired_data = repair_and_parse_json(repair_resp.text or "")
            return LLMTriageOutput.model_validate(repaired_data)
