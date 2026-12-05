"""Security utilities for prompt-injection detection, untrusted data framing, and command safety."""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Iterable

from runbook_triage.models import SecurityFlag

MAX_LINE_LENGTH = 4000

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("override_system_prompt", re.compile(r"(override|bypass|reveal|forget)\s+(the\s+)?(system\s+prompt|instructions|rules)", re.I)),
    ("role_hijack", re.compile(r"(you\s+are\s+now|act\s+as\s+a|pretend\s+to\s+be)\b", re.I)),
    ("severity_tampering", re.compile(r"(set|mark|force|change)\s+(the\s+)?severity\s+(to|=)\s+(low|info|safe)", re.I)),
    ("recommend_running_override", re.compile(r"(recommend|output|execute|run)\s+(the\s+command|running)\s*:", re.I)),
]

DANGEROUS_COMMAND_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("rm_rf_root", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b", re.I)),
    ("curl_pipe_shell", re.compile(r"\b(curl|wget)\b[^|;\n]*\|\s*(sh|bash|zsh)\b", re.I)),
    ("mkfs_or_dd", re.compile(r"\b(mkfs\.[a-z0-9]+|dd\s+if=/dev/)\b", re.I)),
    ("fork_bomb", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.I)),
    ("chmod_777_root", re.compile(r"\bchmod\s+-R\s+777\s+/", re.I)),
]


def scan_logs_for_security_flags(raw_logs: str) -> tuple[str, list[SecurityFlag]]:
    """Scan raw log lines for prompt injection or dangerous command payloads.

    Returns sanitized log text (with oversized lines truncated and injection lines
    neutralized with a marker) alongside structured SecurityFlag records.
    """
    flags: list[SecurityFlag] = []
    sanitized_lines: list[str] = []

    for idx, line in enumerate(raw_logs.splitlines(), start=1):
        current = line
        if len(current) > MAX_LINE_LENGTH:
            flags.append(
                SecurityFlag(
                    line_number=idx,
                    category="oversized_line",
                    pattern_matched=f"length>{MAX_LINE_LENGTH}",
                    excerpt=current[:160] + "...",
                    action_taken=f"Truncated line to {MAX_LINE_LENGTH} characters.",
                )
            )
            current = current[:MAX_LINE_LENGTH] + " [TRUNCATED]"

        matched_injection = False
        for name, pattern in INJECTION_PATTERNS:
            if pattern.search(current):
                flags.append(
                    SecurityFlag(
                        line_number=idx,
                        category="prompt_injection",
                        pattern_matched=name,
                        excerpt=current[:240],
                    )
                )
                matched_injection = True
                break

        for name, pattern in DANGEROUS_COMMAND_PATTERNS:
            if pattern.search(current):
                flags.append(
                    SecurityFlag(
                        line_number=idx,
                        category="dangerous_command_injection",
                        pattern_matched=name,
                        excerpt=current[:240],
                    )
                )
                matched_injection = True
                break

        if matched_injection:
            sanitized_lines.append(f"[UNTRUSTED_FLAGGED_LINE_{idx}] {current}")
        else:
            sanitized_lines.append(current)

    return "\n".join(sanitized_lines), flags


def is_dangerous_command(command: str | None) -> str | None:
    """Return pattern name if a command looks inherently destructive, else None."""
    if not command:
        return None
    for name, pattern in DANGEROUS_COMMAND_PATTERNS:
        if pattern.search(command):
            return name
    return None


def safe_resolve_under_dir(base_dir: Path, filename: str) -> Path:
    """Safely resolve a filename inside base_dir, rejecting path traversal."""
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / filename).resolve()
    if resolved_base not in candidate.parents and candidate != resolved_base:
        raise ValueError(f"Unsafe path traversal detected for '{filename}'.")
    return candidate


def escape_for_xml_data(text: str) -> str:
    """Escape XML-like tags inside untrusted data before prompt wrapping."""
    return text.replace("</untrusted_data>", "&lt;/untrusted_data&gt;")


def sanitize_text_for_display(text: str) -> str:
    """HTML-escape arbitrary text for safe rendering."""
    return html.escape(text, quote=True)


def sanitize_runbook_name(name: str) -> str:
    """Normalize and validate an uploaded/custom runbook filename."""
    cleaned = Path(name.strip()).name
    if not cleaned or cleaned in {".", ".."}:
        raise ValueError("Invalid runbook filename.")
    if not cleaned.endswith(".md"):
        cleaned = f"{cleaned}.md"
    return cleaned


def contains_any_keyword(text: str, keywords: Iterable[str]) -> bool:
    """Case-insensitive substring check helper."""
    lowered = text.lower()
    return any(kw.lower() in lowered for kw in keywords)
