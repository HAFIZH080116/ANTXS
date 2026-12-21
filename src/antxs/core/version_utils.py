"""Strict tool version parser that rejects placeholders and unrelated library versions."""

from __future__ import annotations

import re
from dataclasses import dataclass

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Lines whose version tokens belong to runtime/dependency libraries, NOT the tool itself
_IGNORED_LINE_PREFIXES: tuple[str, ...] = (
    "goversion:",
    "go version",
    "schemaversion:",
    "schema version:",
    "compiler:",
    "platform:",
    "gitcommit:",
    "git commit:",
    "gitdescription:",
    "builddate:",
    "build date:",
    "openssl",
    "using openssl",
    "using bash",
    "php version",
    "java version",
    "found java version",
    "python version",
    "node version",
    "available memory:",
    "using jvm args:",
    "run the ",
    "[!]",
    "[x]",
    "[ press enter",
    "command:",
    "# chown",
)

# Explicit placeholder / non-version strings emitted by distro/dev builds
_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:dev|devel|development|nightly|snapshot|edge|head|trunk|master|main)$", re.I),
    re.compile(
        r"^(?:unknown|none|null|nil|n/?a|tbd|unset|not\s+set|not\s+provided|unspecified)$", re.I
    ),
    re.compile(r"^\[.*(?:not\s+provided|unknown|dev|unset|placeholder).*\]$", re.I),
    re.compile(r"version\s+is\s+set\s+by\s+build\s+process", re.I),
    re.compile(r"built\s+from\s+source", re.I),
    re.compile(r"no\s+version\s+(?:info|information|available|provided)", re.I),
    re.compile(r"^(?:0\.0\.0(?:-dev)?)$", re.I),
)

_LABELED_VERSION_RE = re.compile(
    r"^\s*(?:version|current\s+version|app(?:lication)?\s+version|engine\s+version)\s*[:=]\s*(.+?)\s*$",
    re.I,
)
_SEMVER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9._-])v?(\d+\.\d+(?:\.\d+){0,2}(?:[-+][A-Za-z0-9._-]+)?)(?![A-Za-z0-9._-])"
)
_DATE_ONLY_RE = re.compile(r"^\d{4}\.\d{2}\.\d{2}$")


@dataclass(frozen=True)
class ParsedVersion:
    """Structured result of parsing a tool's self-reported version output."""

    version: str | None
    status: str  # "verified", "placeholder", "unavailable"
    raw_value: str | None = None
    reason: str | None = None


def is_placeholder_version(value: str | None) -> bool:
    """Return True if value is a known placeholder, dev tag, or build-process message."""
    if not value:
        return True
    cleaned = value.strip().strip(".,;:")
    if not cleaned:
        return True
    return any(pat.search(cleaned) for pat in _PLACEHOLDER_PATTERNS)


def parse_tool_version(raw_output: str) -> ParsedVersion:
    """Extract a verified semantic version from tool stdout/stderr without grabbing placeholders or dependency versions."""
    if not raw_output or not raw_output.strip():
        return ParsedVersion(
            version=None,
            status="unavailable",
            reason="Tool tidak mengeluarkan informasi versi.",
        )

    # Strip ANSI color codes and interactive prompts if appended before version (e.g. testssl / lynis)
    cleaned_raw = _ANSI_ESCAPE_RE.sub("", raw_output)
    normalized = re.sub(r"\[\s*Press\s+ENTER[^\]]*\]", "\n", cleaned_raw, flags=re.I)
    lines = [ln.strip() for ln in normalized.splitlines() if ln.strip()]

    # Pass 1: Explicit labeled "Version: ..." line takes strict precedence (catches trivy "Version: dev" and syft "Version: [not provided]")
    for line in lines:
        low = line.lower()
        if any(low.startswith(prefix) for prefix in _IGNORED_LINE_PREFIXES):
            continue
        lbl = _LABELED_VERSION_RE.match(line)
        if not lbl:
            continue
        val = lbl.group(1).strip()
        if is_placeholder_version(val):
            return ParsedVersion(
                version=None,
                status="placeholder",
                raw_value=val[:80],
                reason=f"Tool melaporkan string placeholder, bukan versi rilis terverifikasi: {val[:80]!r}.",
            )
        tok = _SEMVER_TOKEN_RE.search(val)
        if tok:
            candidate = tok.group(1)
            if is_placeholder_version(candidate):
                return ParsedVersion(
                    version=None,
                    status="placeholder",
                    raw_value=candidate,
                    reason=f"Tool melaporkan versi placeholder: {candidate!r}.",
                )
            return ParsedVersion(version=candidate, status="verified", raw_value=val[:80])
        return ParsedVersion(
            version=None,
            status="placeholder"
            if "build" in val.lower() or "dev" in val.lower()
            else "unavailable",
            raw_value=val[:80],
            reason=f"Nilai versi tidak dapat diverifikasi sebagai nomor rilis: {val[:80]!r}.",
        )

    # Pass 2: Check standalone placeholder lines (e.g. gitleaks "version is set by build process")
    for line in lines:
        low = line.lower()
        if any(low.startswith(prefix) for prefix in _IGNORED_LINE_PREFIXES):
            continue
        if is_placeholder_version(line):
            return ParsedVersion(
                version=None,
                status="placeholder",
                raw_value=line[:80],
                reason=f"Tool melaporkan string placeholder, bukan versi rilis terverifikasi: {line[:80]!r}.",
            )

    # Pass 3: Extract semantic version token from non-ignored lines (skipping timestamps/dependency lines)
    for line in lines:
        low = line.lower()
        if any(low.startswith(prefix) for prefix in _IGNORED_LINE_PREFIXES):
            continue
        # Remove inline ISO timestamps (e.g. "2026-10-30 14:52:10") and URLs before matching
        scrubbed = re.sub(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b", " ", line)
        scrubbed = re.sub(r"https?://\S+", " ", scrubbed)
        # Skip pure Go/runtime lines formatted inline
        if re.search(r"\bgo\d+\.\d+", scrubbed, re.I) and "version" not in low:
            continue
        match = _SEMVER_TOKEN_RE.search(scrubbed)
        if not match:
            continue
        candidate = match.group(1)
        if _DATE_ONLY_RE.match(candidate):
            continue
        if is_placeholder_version(candidate):
            return ParsedVersion(
                version=None,
                status="placeholder",
                raw_value=candidate,
                reason=f"Tool melaporkan versi placeholder: {candidate!r}.",
            )
        return ParsedVersion(version=candidate, status="verified", raw_value=line[:80])

    first_line = lines[0][:80] if lines else None
    return ParsedVersion(
        version=None,
        status="unavailable",
        raw_value=first_line,
        reason="Tidak ditemukan nomor versi terverifikasi pada output tool.",
    )
