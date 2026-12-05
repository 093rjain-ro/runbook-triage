"""Vercel serverless ASGI entrypoint for Runbook Triage."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from runbook_triage.app import app  # noqa: E402, F401
