"""Schemathesis API schema validation adapter."""

from __future__ import annotations

from pathlib import Path

from antxs.adapters.base import ToolAdapter, ToolMetadata
from antxs.core.models import (
    Finding,
    ResolvedTarget,
    ScanProfile,
    TargetType,
    ToolCategory,
)


class SchemathesisAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="schemathesis",
        display_name="Schemathesis",
        category=ToolCategory.API,
        binary="schemathesis",
        description="Pengujian properti dan validasi kontrak OpenAPI/GraphQL (opsional di staging berizin).",
        supported_targets=(TargetType.API_SCHEMA,),
        supported_profiles=(ScanProfile.DEEP,),
        output_format="text",
        official_source="https://github.com/schemathesis/schemathesis",
        license_name="MIT",
        version_args=("--version",),
        install_hint="Pasang di virtual environment khusus pengujian API: pip install schemathesis",
    )

    def build_command(
        self,
        binary_path: str,
        target: ResolvedTarget,
        *,
        profile: ScanProfile,
        output_dir: Path,
        rate_limit_rps: float = 2.0,
        offline: bool = False,
    ) -> list[str]:
        return [binary_path, "describe", target.normalized]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        return []
