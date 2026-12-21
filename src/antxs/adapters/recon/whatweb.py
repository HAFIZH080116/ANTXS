"""WhatWeb technology fingerprinting adapter."""

from __future__ import annotations

import json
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


class WhatWebAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="whatweb",
        display_name="WhatWeb",
        category=ToolCategory.RECON,
        binary="whatweb",
        description="Identifikasi teknologi web, CMS, framework, dan header server.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL),
        supported_profiles=(ScanProfile.QUICK, ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://morningstarsecurity.com/research/whatweb",
        license_name="GPL-2.0",
        version_args=("--version",),
        expected_version_markers=("whatweb",),
        install_hint="sudo apt install whatweb",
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
        out_json = output_dir / "whatweb.json"
        url = (
            target.normalized
            if target.normalized.startswith(("http://", "https://"))
            else f"https://{target.normalized}"
        )
        return [
            binary_path,
            "--aggression",
            "1",  # Passive stealthy level 1 (no extra noisy requests)
            "--no-errors",
            f"--log-json={out_json}",
            url,
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_json = output_dir / "whatweb.json"
        if not out_json.is_file():
            return []
        try:
            data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        if not isinstance(data, list):
            return []

        findings: list[Finding] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            plugins = entry.get("plugins") or {}
            detected: list[str] = []
            for name, meta in plugins.items():
                if not isinstance(meta, dict):
                    continue
                versions = meta.get("version") or []
                if versions:
                    detected.append(f"{name} ({', '.join(str(v) for v in versions)})")
                else:
                    detected.append(str(name))
            if detected:
                findings.append(
                    create_finding(
                        title="Web Technologies Fingerprinted",
                        affected_asset=target.host or target.normalized,
                        location=str(entry.get("target", target.normalized)),
                        discovery_tool=self.metadata.name,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.MEDIUM,
                        evidence=", ".join(sorted(detected)[:30]),
                        description="WhatWeb mengidentifikasi komponen teknologi yang digunakan situs target.",
                        impact="Observasi inventaris untuk membantu verifikasi versi dan pemeliharaan patch.",
                        remediation="Pastikan seluruh komponen/CMS diperbarui dan minimalkan eksposur versi.",
                    )
                )
        return findings
