"""Shared DetectionEngine interface, HTTP snapshot, and privacy-safe source iterator."""

from __future__ import annotations

import abc
import os
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from antxs.core.exceptions import ScanCancelledError
from antxs.core.models import ResolvedTarget, ScanProfile, ToolExecutionResult
from antxs.security.privacy import is_ignored_scan_dir, is_sensitive_path
from antxs.security.scope import ScopeManager

MAX_SOURCE_FILE_BYTES = 1024 * 1024  # 1 MiB cap per file
MAX_SOURCE_FILES = 2000
MAX_HTTP_BODY_CHARS = 250_000

SCANNABLE_SOURCE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".jsx",
        ".tsx",
        ".vue",
        ".svelte",
        ".html",
        ".htm",
        ".jinja",
        ".jinja2",
        ".php",
        ".rb",
        ".go",
        ".java",
        ".kt",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".txt",
        ".sh",
    }
)


@dataclass(frozen=True)
class HttpSnapshot:
    """Reusable read-only HTTP response snapshot shared across passive web engines."""

    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: list[str] = field(default_factory=list)
    body: str = ""
    content_type: str = ""
    redirect_chain: list[str] = field(default_factory=list)


@dataclass
class EngineContext:
    """Execution parameters shared cleanly across built-in detection engines."""

    target: ResolvedTarget
    scope_manager: ScopeManager
    profile: ScanProfile = ScanProfile.QUICK
    timeout: float = 15.0
    rate_limit_rps: float = 2.0
    allow_internal: bool = False
    offline: bool = False
    authorize_active: bool = False
    cancel_event: threading.Event | None = None
    deadline: float | None = None
    http_snapshot: HttpSnapshot | None = None

    def check_cancelled(self) -> None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ScanCancelledError("Pemindaian dibatalkan oleh pengguna.")

    def remaining_seconds(self) -> float | None:
        if self.deadline is None:
            return None
        return self.deadline - time.monotonic()

    def is_deadline_exceeded(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline


class DetectionEngine(abc.ABC):
    """Base contract for independent internal ANTXS vulnerability detection engines."""

    name: str
    version: str = "1.1.0"
    category: str = "general"

    @abc.abstractmethod
    def run(self, context: EngineContext) -> ToolExecutionResult:
        """Execute detection strictly within context scope and return normalized findings."""


def is_deadline_hit(
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> bool:
    """Raise ScanCancelledError on user cancellation; return True if deadline expired."""
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Pemindaian kode sumber dibatalkan.")
    return deadline is not None and time.monotonic() >= deadline


def iter_safe_source_files(
    root: Path,
    *,
    suffixes: frozenset[str] | None = None,
    include_special: bool = False,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
    deadline_hit: list[bool] | None = None,
    max_files: int = MAX_SOURCE_FILES,
    max_bytes: int = MAX_SOURCE_FILE_BYTES,
) -> Iterator[tuple[Path, str, str]]:
    """Yield (path, relative_path, content) while skipping sensitive files, symlinks, and oversized files."""

    def _should_stop() -> bool:
        if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
            if deadline_hit is not None:
                deadline_hit.append(True)
            return True
        return False

    if _should_stop():
        return

    allowed_suffixes = suffixes or SCANNABLE_SOURCE_SUFFIXES
    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            if _should_stop():
                return
            dirnames[:] = sorted(d for d in dirnames if not is_ignored_scan_dir(d))
            for fname in sorted(filenames):
                if _should_stop():
                    return
                if len(candidates) >= max_files:
                    break
                candidates.append(Path(dirpath) / fname)
            if len(candidates) >= max_files:
                break

    for path in candidates:
        if _should_stop():
            return
        if path.is_symlink() or is_sensitive_path(path):
            continue
        lower_name = path.name.lower()
        is_special = (
            lower_name == "dockerfile"
            or lower_name.startswith("dockerfile.")
            or (lower_name.startswith("requirements") and path.suffix.lower() == ".txt")
        )
        if not (include_special and is_special) and path.suffix.lower() not in allowed_suffixes:
            continue
        try:
            if not path.is_file() or path.stat().st_size > max_bytes:
                continue
            if _should_stop():
                return
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root)) if root != path else path.name
        yield path, rel, source


def detect_language_tag(path: Path) -> str:
    """Return canonical language identifier for a source file."""
    ext = path.suffix.lower()
    mapping = {
        ".py": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".vue": "javascript",
        ".svelte": "javascript",
        ".html": "html",
        ".htm": "html",
        ".jinja": "html",
        ".jinja2": "html",
        ".php": "php",
        ".java": "java",
        ".kt": "java",
        ".go": "go",
        ".rb": "ruby",
    }
    return mapping.get(ext, "text")
