"""Checkov, Kubescape, kube-bench, and Prowler adapters."""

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
from antxs.findings.normalizer import create_finding, map_severity_string


class CheckovAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="checkov",
        display_name="Checkov",
        category=ToolCategory.CLOUD,
        binary="checkov",
        description="Analisis keamanan Infrastructure as Code (Terraform, Kubernetes, Dockerfile).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://www.checkov.io/",
        license_name="Apache-2.0",
        version_args=("--version",),
        install_hint="Pasang melalui venv/pipx resmi bridgecrewio/checkov.",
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
        return [binary_path, "-d", target.normalized, "-o", "json", "--quiet", "--compact"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            raw = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        blocks = raw if isinstance(raw, list) else [raw]
        findings: list[Finding] = []
        for blk in blocks:
            if not isinstance(blk, dict):
                continue
            for check in (blk.get("results") or {}).get("failed_checks") or []:
                if not isinstance(check, dict):
                    continue
                findings.append(
                    create_finding(
                        title=f"{check.get('check_id', 'CKV')}: {check.get('check_name', 'IaC Finding')}",
                        affected_asset=Path(target.normalized).name,
                        location=str(check.get("file_path", target.normalized)),
                        discovery_tool=self.metadata.name,
                        severity=map_severity_string(check.get("severity") or "MEDIUM"),
                        confidence=Confidence.HIGH,
                        evidence=f"resource={check.get('resource', '-')}",
                        description=str(check.get("check_name", "Miskonfigurasi IaC terdeteksi.")),
                        impact="Konfigurasi infrastruktur berpotensi tidak mematuhi praktik terbaik.",
                        remediation="Perbaiki definisi IaC sesuai rekomendasi Checkov.",
                    )
                )
        return findings


class KubescapeAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="kubescape",
        display_name="Kubescape",
        category=ToolCategory.CLOUD,
        binary="kubescape",
        description="Pemeriksaan manifest Kubernetes terhadap benchmark CIS/NSA secara lokal.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://kubescape.io/",
        license_name="Apache-2.0",
        version_args=("version",),
        install_hint="Pasang dari rilis resmi kubescape/kubescape.",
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
        out_file = output_dir / "kubescape.json"
        return [
            binary_path,
            "scan",
            target.normalized,
            "--format",
            "json",
            "--output",
            str(out_file),
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_file = output_dir / "kubescape.json"
        if not out_file.is_file():
            return []
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for ctrl in ((data.get("summaryDetails") or {}).get("controls") or {}).values():
            if not isinstance(ctrl, dict) or ctrl.get("status") != "failed":
                continue
            findings.append(
                create_finding(
                    title=str(ctrl.get("name", "Kubescape Control Failed")),
                    affected_asset=Path(target.normalized).name,
                    location=target.normalized,
                    discovery_tool=self.metadata.name,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    evidence=f"control_id={ctrl.get('controlID', '-')}",
                    description=f"Kontrol keamanan Kubernetes gagal: {ctrl.get('name', '-')}.",
                    impact="Konfigurasi cluster/manifest menyimpang dari standar pengerasan Kubernetes.",
                    remediation="Perkuat manifest sesuai panduan CIS/NSA Kubernetes.",
                )
            )
        return findings


class KubeBenchAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="kube-bench",
        display_name="kube-bench",
        category=ToolCategory.CLOUD,
        binary="kube-bench",
        description="Audit CIS Kubernetes Benchmark (hanya pada node cluster yang diotorisasi).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.DEEP,),
        output_format="json",
        official_source="https://github.com/aquasecurity/kube-bench",
        license_name="Apache-2.0",
        version_args=("version",),
        requires_root=True,
        install_hint="Pasang dari rilis resmi aquasecurity/kube-bench.",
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
        return [binary_path, "run", "--json"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for ctrl in data.get("Controls") or []:
            for test in ctrl.get("tests") or []:
                for res in test.get("results") or []:
                    if res.get("status") != "FAIL":
                        continue
                    findings.append(
                        create_finding(
                            title=f"CIS K8s {res.get('test_number', '')}: {res.get('test_desc', 'Benchmark Fail')}",
                            affected_asset="kubernetes-node",
                            location=str(res.get("test_number", "cis")),
                            discovery_tool=self.metadata.name,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            evidence=str(res.get("reason") or "FAIL"),
                            description=str(
                                res.get("test_desc", "Pemeriksaan CIS Kubernetes gagal.")
                            ),
                            impact="Konfigurasi Kubernetes tidak sesuai baseline CIS.",
                            remediation=str(
                                res.get("remediation") or "Terapkan langkah pengerasan CIS."
                            ),
                        )
                    )
        return findings


class ProwlerAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="prowler",
        display_name="Prowler",
        category=ToolCategory.CLOUD,
        binary="prowler",
        description="Audit keamanan konfigurasi cloud (hanya dijalankan secara eksplisit dengan izin read-only).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.DEEP,),
        output_format="json",
        official_source="https://github.com/prowler-cloud/prowler",
        license_name="Apache-2.0",
        version_args=("--version",),
        install_hint="Pasang melalui pipx resmi prowler (memerlukan kredensial cloud read-only).",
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
        return [binary_path, "--version"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        return []
