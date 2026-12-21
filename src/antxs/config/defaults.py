"""Default local-first paths and safe configuration values for ANTXS."""

from __future__ import annotations

import os
from pathlib import Path


def _is_antxs_workspace(directory: Path) -> bool:
    pyproject = directory / "pyproject.toml"
    if not pyproject.is_file():
        return False
    try:
        content = pyproject.read_text(encoding="utf-8", errors="replace")[:1024]
    except OSError:
        return False
    return 'name = "antxs"' in content


def get_default_data_dir() -> Path:
    """Resolve local data directory (env override > workspace data > XDG)."""
    env_dir = os.environ.get("ANTXS_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    cwd = Path.cwd()
    if _is_antxs_workspace(cwd) and (cwd / "data").is_dir():
        return (cwd / "data").resolve()
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else Path.home() / ".local" / "share"
    return (base / "antxs").resolve()


def get_default_report_dir() -> Path:
    """Resolve local report output directory."""
    env_dir = os.environ.get("ANTXS_REPORT_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    cwd = Path.cwd()
    if _is_antxs_workspace(cwd) and (cwd / "reports").is_dir():
        return (cwd / "reports").resolve()
    return get_default_data_dir() / "reports"


def get_default_config_path() -> Path:
    """Resolve local YAML configuration file path."""
    env_cfg = os.environ.get("ANTXS_CONFIG_PATH")
    if env_cfg:
        return Path(env_cfg).expanduser().resolve()
    return get_default_data_dir() / "config.yaml"
