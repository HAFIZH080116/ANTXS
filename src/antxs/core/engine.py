"""High-level ANTXSEngine facade wiring config, database, registry, orchestrator, reporting, and updates."""

from __future__ import annotations

from pathlib import Path

from antxs.adapters.registry import ToolRegistry
from antxs.config.manager import ConfigurationManager
from antxs.core.env import detect_environment
from antxs.core.logging_setup import configure_logging
from antxs.core.models import (
    EnvironmentInfo,
    ScanConfig,
    ScanRecord,
    ToolInfo,
    UpdateItemStatus,
)
from antxs.core.orchestrator import ProgressCallback, ScanOrchestrator
from antxs.database.manager import DatabaseManager
from antxs.reporting.generator import ReportGenerator
from antxs.updates.manager import UpdateManager


class ANTXSEngine:
    """Single clean entrypoint coordinating all ANTXS local subsystems."""

    def __init__(self, config_path: Path | None = None) -> None:
        self.config_manager = ConfigurationManager(config_path=config_path)
        self.config = self.config_manager.config
        self.logger = configure_logging(self.config_manager.log_dir, level=self.config.log_level)
        self.db = DatabaseManager(self.config_manager.db_path)
        self.registry = ToolRegistry()
        self.reporter = ReportGenerator(self.config_manager.report_dir)
        self.orchestrator = ScanOrchestrator(
            registry=self.registry,
            db=self.db,
            reporter=self.reporter,
            disabled_tools=self.config.disabled_tools,
        )
        self.updater = UpdateManager(self.db)

    def doctor(self) -> tuple[EnvironmentInfo, list[ToolInfo]]:
        """Inspect Kali/Python environment and all registered tools."""
        return detect_environment(), self.registry.detect_all(include_stubs=True)

    def list_tools(self, *, include_stubs: bool = True) -> list[ToolInfo]:
        return self.registry.detect_all(include_stubs=include_stubs)

    def scan(
        self, config: ScanConfig, *, on_progress: ProgressCallback | None = None
    ) -> ScanRecord:
        return self.orchestrator.run_scan(config, on_progress=on_progress)

    def check_updates(self, *, offline: bool = True) -> list[UpdateItemStatus]:
        tools = self.registry.detect_all(include_stubs=False)
        return self.updater.check_updates(tools, offline=offline)
