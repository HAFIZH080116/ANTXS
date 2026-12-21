"""YAML ConfigurationManager with safe defaults and least-privilege permissions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from antxs.config.defaults import (
    get_default_config_path,
    get_default_data_dir,
    get_default_report_dir,
)
from antxs.core.exceptions import ConfigurationError
from antxs.security.permissions import ensure_private_dir, secure_file_permissions


class DashboardSettings(BaseModel):
    """Settings for the optional local-only web dashboard."""

    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1024, le=65535)


class ScanDefaults(BaseModel):
    """Safe default scan limits."""

    model_config = ConfigDict(extra="forbid")

    default_profile: str = "quick"
    timeout_seconds: int = Field(default=120, ge=5, le=3600)
    per_tool_timeout: int = Field(default=60, ge=5, le=1800)
    rate_limit_rps: float = Field(default=2.0, gt=0.0, le=20.0)
    max_crawl_depth: int = Field(default=2, ge=1, le=5)
    report_formats: list[str] = Field(default_factory=lambda: ["html", "json"])
    allow_internal_by_default: bool = False


class ANTXSConfig(BaseModel):
    """Root local ANTXS configuration (zero telemetry, zero cloud AI keys)."""

    model_config = ConfigDict(extra="forbid")

    data_dir: str = Field(default_factory=lambda: str(get_default_data_dir()))
    report_dir: str = Field(default_factory=lambda: str(get_default_report_dir()))
    log_level: str = "INFO"
    offline_mode: bool = False
    telemetry_enabled: bool = False  # Always False; enforced in code
    scan: ScanDefaults = Field(default_factory=ScanDefaults)
    dashboard: DashboardSettings = Field(default_factory=DashboardSettings)
    disabled_tools: list[str] = Field(default_factory=list)


class ConfigurationManager:
    """Loads, validates, and persists local ANTXS YAML configuration."""

    def __init__(self, config_path: Path | None = None) -> None:
        self.config_path = (config_path or get_default_config_path()).resolve()
        self.config: ANTXSConfig = self.load()

    def load(self) -> ANTXSConfig:
        """Load YAML config from disk or fall back to safe defaults."""
        if not self.config_path.is_file():
            return ANTXSConfig()
        try:
            raw_text = self.config_path.read_text(encoding="utf-8")
            parsed: Any = yaml.safe_load(raw_text) or {}
            if not isinstance(parsed, dict):
                raise ConfigurationError(
                    f"Isi file konfigurasi harus berupa mapping YAML: {self.config_path}"
                )
            cfg = ANTXSConfig.model_validate(parsed)
            # Enforce privacy-first invariant: telemetry can never be enabled.
            if cfg.telemetry_enabled:
                cfg.telemetry_enabled = False
            return cfg
        except (OSError, yaml.YAMLError, ValidationError) as exc:
            raise ConfigurationError(
                f"Gagal memuat konfigurasi {self.config_path}: {exc}",
                hint="Jalankan `antxs config init` untuk membuat ulang konfigurasi default yang valid.",
            ) from exc

    def save(self, config: ANTXSConfig | None = None) -> Path:
        """Write configuration YAML with 0600 permissions."""
        cfg = config or self.config
        cfg.telemetry_enabled = False
        ensure_private_dir(self.config_path.parent)
        data = cfg.model_dump(mode="json")
        header = (
            "# Konfigurasi lokal ANTXS\n"
            "# Privacy-first: tidak ada telemetri, tidak ada cloud AI, tidak ada upload eksternal.\n"
        )
        self.config_path.write_text(
            header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        secure_file_permissions(self.config_path)
        self.config = cfg
        return self.config_path

    @property
    def data_dir(self) -> Path:
        return ensure_private_dir(Path(self.config.data_dir).expanduser().resolve())

    @property
    def report_dir(self) -> Path:
        return ensure_private_dir(Path(self.config.report_dir).expanduser().resolve())

    @property
    def log_dir(self) -> Path:
        return ensure_private_dir(self.data_dir / "logs")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "antxs.db"
