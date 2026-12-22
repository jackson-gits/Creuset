"""
ui/redact.py
────────────
Redact API keys and tokens from UI logs, job events, and error messages.
"""

from __future__ import annotations

import os
import re
from typing import Iterable

_ENV_SECRET_KEYS = (
    "LLM_API_KEY",
    "JUDGE_API_KEY",
    "ROUTER_API_KEY",
    "MONITOR_WEBHOOK_URL",
    "GITHUB_TOKEN",
    "GH_TOKEN",
)

_KEY_PATTERNS = (
    re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s\"']+"),
)


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Replace known env secrets and common API key shapes with [REDACTED]."""
    if not text:
        return text
    out = text
    secrets = [
        *(os.environ.get(k, "") for k in _ENV_SECRET_KEYS),
        *extra_secrets,
    ]
    for secret in secrets:
        s = (secret or "").strip()
        if len(s) >= 8 and s not in ("sandbox-placeholder-key", "your-key-here", "changeme"):
            out = out.replace(s, "[REDACTED]")
    for pat in _KEY_PATTERNS:
        if pat.groups:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out
