"""Katana safe web crawler adapter."""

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


class KatanaAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="katana",
        display_name="Katana",
        category=ToolCategory.RECON,
        binary="katana",
        description="Crawling endpoint web terkontrol dalam batas scope host target.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="jsonl",
        official_source="https://github.com/projectdiscovery/katana",
        license_name="MIT",
        version_args=("-version",),
        expected_version_markers=("katana", "current version"),
        install_hint="sudo apt install katana",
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
        url = (
            target.normalized
            if target.normalized.startswith(("http://", "https://"))
            else f"https://{target.normalized}"
        )
        depth = "2" if profile == ScanProfile.STANDARD else "3"
        return [
            binary_path,
            "-u",
            url,
            "-d",
            depth,
            "-fs",
            "fqdn",  # Strict same-host scope lock!
            "-silent",
            "-jsonl",
            "-rl",
            str(max(1, int(rate_limit_rps))),
            "-timeout",
            "10",
            "-disable-update-check",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        urls: list[str] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            req = item.get("request") or {}
            ep = req.get("endpoint") or item.get("url")
            if isinstance(ep, str) and ep:
                urls.append(ep)
        unique_urls = sorted(set(urls))
        if not unique_urls:
            return []
        return [
            create_finding(
                title=f"Discovered {len(unique_urls)} In-Scope Web Endpoints",
                affected_asset=target.host or target.normalized,
                location=target.normalized,
                discovery_tool=self.metadata.name,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence="\n".join(unique_urls[:25]),
                description="Katana memetakan endpoint dalam batas FQDN target.",
                impact="Inventarisasi permukaan aplikasi web untuk tinjauan otorisasi dan konfigurasi.",
                remediation="Tinjau setiap endpoint untuk memastikan kontrol akses dan validasi input memadai.",
            )
        ]
