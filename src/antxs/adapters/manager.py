"""Selects appropriate tool adapters for each target type, profile, and safety policy."""

from __future__ import annotations

from antxs.adapters.base import ToolAdapter
from antxs.adapters.registry import ToolRegistry
from antxs.core.models import ScanProfile, TargetType, ToolStatus


class ToolAdapterManager:
    """Determines which safe, available external adapters should execute for a scan."""

    def __init__(self, registry: ToolRegistry, *, disabled_tools: list[str] | None = None) -> None:
        self.registry = registry
        self.disabled_tools = {t.lower() for t in (disabled_tools or [])}

    def select_adapters(
        self,
        target_type: TargetType,
        profile: ScanProfile,
        *,
        requested_tools: list[str] | None = None,
        offline: bool = False,
    ) -> tuple[list[ToolAdapter], list[dict[str, str]]]:
        """Return (runnable_adapters, skipped_entries_with_reason)."""
        runnable: list[ToolAdapter] = []
        skipped: list[dict[str, str]] = []
        requested_set = {t.strip().lower() for t in requested_tools} if requested_tools else None

        for adapter in self.registry.list_adapters():
            meta = adapter.metadata
            if requested_set is not None and meta.name.lower() not in requested_set:
                continue
            if meta.name.lower() in self.disabled_tools:
                skipped.append(
                    {"tool": meta.name, "reason": "Dinonaktifkan melalui konfigurasi lokal."}
                )
                continue
            if target_type not in meta.supported_targets:
                continue
            if profile not in meta.supported_profiles:
                continue
            if offline and not meta.safe_for_offline:
                skipped.append({"tool": meta.name, "reason": "Mode offline aktif."})
                continue

            info = adapter.detect()
            if info.status != ToolStatus.AVAILABLE:
                skipped.append(
                    {
                        "tool": meta.name,
                        "status": info.status.value,
                        "reason": info.status_reason or f"Status: {info.status.value}",
                    }
                )
                continue
            runnable.append(adapter)

        return runnable, skipped
