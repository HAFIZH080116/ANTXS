"""Privacy-first guards preventing inspection or exposure of sensitive files."""

from __future__ import annotations

import fnmatch
from pathlib import Path

# Explicitly allowed template/example filenames
ALLOWED_EXAMPLE_NAMES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
    }
)

# Sensitive filenames that ANTXS must never inspect, log, or expose
SENSITIVE_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        ".env.staging",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
        "secrets.json",
        ".netrc",
        ".pypirc",
        ".npmrc",
        ".pgpass",
        "authorized_keys",
        "known_hosts",
        "shadow",
    }
)

SENSITIVE_GLOB_PATTERNS: tuple[str, ...] = (
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    "*credentials*.json",
    "*secrets*.json",
    "*.secret",
)


def is_sensitive_filename(filename: str) -> bool:
    """Return True if a filename matches ANTXS's sensitive file blocklist."""
    lower = filename.lower()
    if lower in ALLOWED_EXAMPLE_NAMES:
        return False
    if lower in SENSITIVE_EXACT_NAMES:
        return True
    return any(fnmatch.fnmatch(lower, pattern) for pattern in SENSITIVE_GLOB_PATTERNS)


def is_sensitive_path(path: Path) -> bool:
    """Return True if a path points to a sensitive file or directory."""
    if is_sensitive_filename(path.name):
        return True
    lower_parts = {p.lower() for p in path.parts}
    return bool(lower_parts & {".ssh", ".gnupg", ".aws", ".kube"})


def is_ignored_scan_dir(dirname: str) -> bool:
    """Directories skipped during local repository scans."""
    return dirname in {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        ".tox",
        "dist",
        "build",
    }
