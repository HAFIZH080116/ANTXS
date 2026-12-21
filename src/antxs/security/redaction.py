"""Evidence and log redaction to prevent leaking secrets or credentials."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private keys (full block OR truncated header)
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        f"-----BEGIN PRIVATE KEY-----\n{REDACTED}\n-----END PRIVATE KEY-----",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*", re.IGNORECASE),
        f"-----BEGIN PRIVATE KEY----- {REDACTED}",
    ),
    # Authorization headers (Bearer, Basic, Token, Digest, or raw)
    (
        re.compile(
            r"(?i)(authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?)[A-Za-z0-9._~+/=-]{6,}",
        ),
        rf"\1{REDACTED}",
    ),
    # Cookie & Set-Cookie values (redacts ALL pairs in multi-cookie Cookie headers)
    (
        re.compile(r"(?i)(set-cookie\s*[:=]\s*[^=;\r\n]+=)[^;\r\n]+"),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(r"(?i)\bcookie\s*[:=]\s*[^\r\n]+"),
        f"Cookie: {REDACTED}",
    ),
    # Generic JWT tokens (keep non-sensitive marker only)
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    # AWS access keys & Google API keys
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35,45}\b"),
        "[REDACTED_API_KEY]",
    ),
    # GitHub / GitLab / Slack / OpenAI-like token prefixes
    (
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"sk-[A-Za-z0-9_-]{20,})\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    # Key/value assignments for passwords, secrets, tokens, api_keys
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|"
            r"access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key)"
            r"\s*[\"']?\s*[:=]\s*[\"']?)([^\s\"',;}{)]{4,})"
        ),
        rf"\1{REDACTED}",
    ),
    # URL userinfo credentials https://user:pass@host
    (
        re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@"),
        rf"\1{REDACTED}:{REDACTED}@",
    ),
)


def redact_text(text: str, *, max_length: int = 4000) -> str:
    """Redact sensitive values from text and bound its length."""
    if not text:
        return ""
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    if len(result) > max_length:
        result = result[:max_length] + "\n...[dipotong untuk keamanan & keterbacaan]..."
    return result


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values redacted."""
    sensitive_names = {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
    }
    cleaned: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in sensitive_names:
            if key.lower() == "set-cookie":
                # Keep cookie attribute names/flags without exposing secret cookie value
                parts = [p.strip() for p in value.split(";")]
                if parts and "=" in parts[0]:
                    name, _ = parts[0].split("=", 1)
                    parts[0] = f"{name}={REDACTED}"
                cleaned[key] = "; ".join(parts)
            else:
                cleaned[key] = REDACTED
        else:
            cleaned[key] = redact_text(value, max_length=512)
    return cleaned


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive fields in a dict (shallow-safe copy)."""
    sensitive_keys = {
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
        "cookie",
        "set-cookie",
    }
    output: dict[str, Any] = {}
    for key, val in data.items():
        if key.lower() in sensitive_keys:
            output[key] = REDACTED
        elif isinstance(val, str):
            output[key] = redact_text(val, max_length=2000)
        elif isinstance(val, dict):
            output[key] = redact_mapping(val)
        elif isinstance(val, list):
            output[key] = [
                redact_mapping(item)
                if isinstance(item, dict)
                else (redact_text(item, max_length=1000) if isinstance(item, str) else item)
                for item in val
            ]
        else:
            output[key] = val
    return output
