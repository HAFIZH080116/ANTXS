"""Detect Kali Linux, Python runtime, virtualenv, and package managers."""

from __future__ import annotations

import platform
import shutil
import sqlite3
import sys
from pathlib import Path

from antxs.core.models import EnvironmentInfo


def _parse_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            data[key.strip()] = val.strip().strip('"').strip("'")
    except OSError:
        return data
    return data


def detect_environment() -> EnvironmentInfo:
    """Inspect current Linux/Kali runtime without modifying anything."""
    os_rel = _parse_os_release()
    os_id = os_rel.get("ID", "").lower()
    os_name = os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or platform.system()
    os_version = os_rel.get("VERSION_ID") or platform.release()
    os_codename = os_rel.get("VERSION_CODENAME") or "unknown"
    is_kali = os_id == "kali" or "kali" in os_name.lower()

    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix) or hasattr(sys, "real_prefix")

    package_managers: list[str] = []
    for pm in ("apt", "apt-get", "dpkg", "pip3", "pip", "npm", "composer"):
        if shutil.which(pm):
            package_managers.append(pm)

    notes: list[str] = []
    if is_kali and os_codename == "kali-rolling":
        notes.append("Kali Linux Rolling terdeteksi.")
    if not in_venv:
        notes.append(
            "Menjalankan di Python sistem; disarankan memakai virtual environment "
            "(venv) untuk pengembangan/instalasi lokal."
        )
    if sys.version_info < (3, 11):  # noqa: UP036  # helpful runtime guard for older interpreters
        notes.append("Python >= 3.11 direkomendasikan untuk kompatibilitas penuh ANTXS.")

    return EnvironmentInfo(
        os_name=os_name,
        os_version=os_version,
        os_codename=os_codename,
        is_kali=is_kali,
        kernel=platform.release(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        python_executable=sys.executable,
        in_virtualenv=in_venv,
        sqlite_version=sqlite3.sqlite_version,
        package_managers=package_managers,
        notes=notes,
    )
