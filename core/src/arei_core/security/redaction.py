"""Deterministic Secret Redaction Filter for logs, audit records, errors, and LLM dispatch."""
from __future__ import annotations

import re
import threading
from typing import Any

REDACTED_TOKEN = "[REDACTED_SECRET]"

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Anthropic / OpenAI / Google API keys
    (re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{12,}\b"), REDACTED_TOKEN),
    (re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9\-_]{16,}\b"), REDACTED_TOKEN),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), REDACTED_TOKEN),
    # Offline Master Recovery Key formatted token
    (re.compile(r"\bAREI-MRK1(?:-[A-Z0-9]{4,8}){4,}\b"), REDACTED_TOKEN),
    # Bearer / Basic authorization tokens & JWTs
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 " + REDACTED_TOKEN),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\b"), REDACTED_TOKEN),
    # Embedded credentials in URLs (scheme://user:password@host)
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s]+)(@)"), r"\1" + REDACTED_TOKEN + r"\3"),
    # Inline key/secret assignments (api_key=..., token: "...")
    (
        re.compile(
            r"(?i)\b(api[-_]?key|access[-_]?token|refresh[-_]?token|secret|password|passwd|private[-_]?key|master[-_]?recovery[-_]?key)\b(\s*[:=]\s*)([\"']?)([^\s,;\"']{6,})\3"
        ),
        r"\1\2\3" + REDACTED_TOKEN + r"\3",
    ),
)

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "bootstrap_secret",
        "session_key",
        "master_recovery_key",
        "recovery_key",
        "ork",
        "dek",
        "dek_audit",
        "kek_recovery",
        "x-api-key",
        "x-goog-api-key",
    }
)


class SecretRedactor:
    """Thread-safe deterministic scrubber for static patterns and registered runtime secrets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runtime_secrets: set[str] = set()

    def register_secret(self, value: str | bytes | bytearray) -> None:
        """Register a runtime secret literal so exact matches are always scrubbed."""
        if isinstance(value, (bytes, bytearray)):
            text = value.decode("utf-8", errors="ignore").strip()
        else:
            text = str(value).strip()
        if len(text) >= 6:
            with self._lock:
                self._runtime_secrets.add(text)

    def clear_runtime_secrets(self) -> None:
        with self._lock:
            self._runtime_secrets.clear()

    def scrub_text(self, text: str) -> str:
        """Scrub registered secret literals and known credential patterns from a string."""
        if not text:
            return text
        out = text
        with self._lock:
            secrets_snapshot = sorted(self._runtime_secrets, key=len, reverse=True)
        for literal in secrets_snapshot:
            if literal in out:
                out = out.replace(literal, REDACTED_TOKEN)
        for pattern, replacement in _SECRET_PATTERNS:
            out = pattern.sub(replacement, out)
        return out

    def scrub_value(self, value: Any) -> Any:
        """Recursively scrub strings and sensitive dictionary fields."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, dict):
            cleaned: dict[Any, Any] = {}
            for k, v in value.items():
                key_str = str(k).strip().lower()
                if key_str in _SENSITIVE_FIELD_NAMES:
                    cleaned[k] = REDACTED_TOKEN
                else:
                    cleaned[k] = self.scrub_value(v)
            return cleaned
        if isinstance(value, list):
            return [self.scrub_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.scrub_value(item) for item in value)
        return value
