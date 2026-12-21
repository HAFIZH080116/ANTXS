"""Lynis local Linux hardening audit adapter (non-destructive, read-only)."""

from __future__ import annotations

from pathlib import Path

from antxs.adapters.base import ToolAdapter, ToolMetadata
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    ScanProfile,
    Severity,
    TargetType,
    ToolCategory,
)
from antxs.findings.normalizer import create_finding


class LynisAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="lynis",
        display_name="Lynis",
        category=ToolCategory.SYSTEM,
        binary="lynis",
        description="Audit pengerasan (hardening) sistem Linux lokal secara non-destruktif.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.DEEP,),
        output_format="dat",
        official_source="https://cisofy.com/lynis/",
        license_name="GPL-3.0",
        version_args=("show", "version"),
        requires_root=False,
        install_hint="sudo apt install lynis",
        safe_for_offline=True,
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
        report_file = output_dir / "lynis-report.dat"
        log_file = output_dir / "lynis.log"
        return [
            binary_path,
            "audit",
            "system",
            "--quick",
            "--quiet",
            "--no-colors",
            "--report-file",
            str(report_file),
            "--logfile",
            str(log_file),
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        report_file = output_dir / "lynis-report.dat"
        if not report_file.is_file():
            return []
        findings: list[Finding] = []
        for raw_line in report_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if line.startswith("warning[]="):
                val = line.split("=", 1)[1]
                findings.append(
                    create_finding(
                        title=f"Lynis Hardening Warning: {val.split('|', 1)[0]}",
                        affected_asset="local-host",
                        location="/",
                        discovery_tool=self.metadata.name,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        evidence=val,
                        description="Lynis menemukan peringatan konfigurasi keamanan host Linux.",
                        impact="Konfigurasi host dapat diperkeras untuk mengurangi permukaan serangan lokal.",
                        remediation="Tinjau rekomendasi Lynis untuk ID pengujian terkait.",
                    )
                )
            elif line.startswith("suggestion[]="):
                val = line.split("=", 1)[1]
                findings.append(
                    create_finding(
                        title=f"Lynis Hardening Suggestion: {val.split('|', 1)[0]}",
                        affected_asset="local-host",
                        location="/",
                        discovery_tool=self.metadata.name,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        evidence=val,
                        description="Saran pengerasan sistem dari Lynis.",
                        impact="Peningkatan postur keamanan sistem Linux.",
                        remediation="Terapkan saran pengerasan sesuai kebutuhan operasional.",
                    )
                )
        return findings
