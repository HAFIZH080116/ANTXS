"""Least-privilege file and directory permission helpers."""

from __future__ import annotations

import os
import stat
from pathlib import Path

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def ensure_private_dir(path: Path) -> Path:
    """Create directory with owner-only permissions (0700) where supported."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        current = stat.S_IMODE(path.stat().st_mode)
        if current != PRIVATE_DIR_MODE:
            os.chmod(path, PRIVATE_DIR_MODE)
    except OSError:
        # Ignore chmod errors on virtual filesystems that disallow it.
        pass
    return path


def secure_file_permissions(path: Path) -> None:
    """Restrict file permissions to owner read/write (0600)."""
    if not path.exists():
        return
    try:
        current = stat.S_IMODE(path.stat().st_mode)
        if current != PRIVATE_FILE_MODE:
            os.chmod(path, PRIVATE_FILE_MODE)
    except OSError:
        pass


def secure_sqlite_files(db_path: Path) -> None:
    """Restrict SQLite database and WAL/SHM/journal sidecar files to 0600."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists() and not candidate.is_symlink():
            secure_file_permissions(candidate)


def check_file_is_private(path: Path) -> bool:
    """Return True if path is not readable/writable by group or others."""
    if not path.exists():
        return True
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        return (mode & 0o077) == 0
    except OSError:
        return False
