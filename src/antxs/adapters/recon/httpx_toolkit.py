"""ProjectDiscovery HTTPx Toolkit adapter (avoids collision with Python httpx CLI)."""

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


class HttpxToolkitAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="httpx-toolkit",
        display_name="HTTPx Toolkit (ProjectDiscovery)",
        category=ToolCategory.RECON,
        binary="httpx-toolkit",
        alternate_binaries=(),  # Explicitly avoid /usr/bin/httpx (Python CLI!)
        description="Probing HTTP/HTTPS cepat, deteksi status, judul halaman, dan teknologi.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL, TargetType.IP),
        supported_profiles=(ScanProfile.QUICK, ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="jsonl",
        official_source="https://github.com/projectdiscovery/httpx",
        license_name="MIT",
        version_args=("-version",),
        expected_version_markers=("projectdiscovery", "httpx"),
        forbidden_version_markers=("no such option: -e", "usage: httpx [options] url"),
        install_hint="sudo apt install httpx-toolkit",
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
        rate = max(1, int(rate_limit_rps))
        return [
            binary_path,
            "-u",
            target.normalized,
            "-silent",
            "-json",
            "-title",
            "-status-code",
            "-tech-detect",
            "-no-color",
            "-disable-update-check",
            "-rate-limit",
            str(rate),
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        findings: list[Finding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = str(item.get("url", target.normalized))
            status = item.get("status_code")
            title = item.get("title") or "-"
            tech = item.get("tech") or []
            evidence = f"status={status}, title={title}, tech={', '.join(str(t) for t in tech)}"
            findings.append(
                create_finding(
                    title=f"HTTP Service Observed (HTTP {status})",
                    affected_asset=target.host or target.normalized,
                    location=url,
                    discovery_tool=self.metadata.name,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    evidence=evidence,
                    description="Layanan HTTP aktif merespons probe aman dari httpx-toolkit.",
                    impact="Observasi inventaris layanan web.",
                    remediation="Pastikan layanan memang ditujukan untuk diakses dan terkonfigurasi dengan aman.",
                )
            )
        return findings
