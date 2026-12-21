"""Trivy, OSV-Scanner, Syft, Grype, pip-audit, npm audit, and composer audit adapters."""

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


class TrivyAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="trivy",
        display_name="Trivy",
        category=ToolCategory.DEPENDENCIES,
        binary="trivy",
        description="Audit kerentanan dependensi, Dockerfile, IaC, dan miskonfigurasi lokal.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/aquasecurity/trivy",
        license_name="Apache-2.0",
        version_args=("--version",),
        expected_version_markers=("version",),
        install_hint="sudo apt install trivy",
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
        out_file = output_dir / "trivy.json"
        cmd = [
            binary_path,
            "fs",
            "--format",
            "json",
            "--quiet",
            "--output",
            str(out_file),
            "--scanners",
            "vuln,misconfig",
        ]
        if offline:
            cmd.append("--offline-scan")
            cmd.append("--skip-db-update")
        cmd.append(target.normalized)
        return cmd

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_file = output_dir / "trivy.json"
        if not out_file.is_file():
            return []
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for res in data.get("Results") or []:
            if not isinstance(res, dict):
                continue
            artifact = str(res.get("Target", target.normalized))
            for vuln in res.get("Vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vid = str(vuln.get("VulnerabilityID", ""))
                pkg = str(vuln.get("PkgName", "package"))
                installed = str(vuln.get("InstalledVersion", "-"))
                fixed = str(vuln.get("FixedVersion", "belum tersedia"))
                findings.append(
                    create_finding(
                        title=f"Vulnerable Dependency: {pkg} ({vid})",
                        affected_asset=Path(target.normalized).name,
                        location=f"{artifact} -> {pkg}=={installed}",
                        discovery_tool=self.metadata.name,
                        severity=map_severity_string(vuln.get("Severity")),
                        confidence=Confidence.HIGH,
                        evidence=f"installed={installed}, fixed={fixed}",
                        description=str(
                            vuln.get("Title")
                            or vuln.get("Description")
                            or f"Kerentanan {vid} pada {pkg}."
                        ),
                        impact="Dependensi rentan meningkatkan risiko supply chain (OWASP A03:2025).",
                        remediation=f"Perbarui `{pkg}` ke versi `{fixed}` jika tersedia.",
                        cve_ids=[vid] if vid.startswith("CVE-") else [],
                        cwe_ids=[str(c) for c in (vuln.get("CweIDs") or [])] + ["CWE-1104"],
                    )
                )
            for mis in res.get("Misconfigurations") or []:
                if not isinstance(mis, dict):
                    continue
                findings.append(
                    create_finding(
                        title=str(mis.get("Title") or mis.get("ID") or "Trivy Misconfiguration"),
                        affected_asset=Path(target.normalized).name,
                        location=artifact,
                        discovery_tool=self.metadata.name,
                        severity=map_severity_string(mis.get("Severity")),
                        confidence=Confidence.HIGH,
                        evidence=str(mis.get("Message") or "")[:400],
                        description=str(
                            mis.get("Description") or "Miskonfigurasi IaC/container terdeteksi."
                        ),
                        impact="Miskonfigurasi dapat melemahkan isolasi dan kontrol akses.",
                        remediation=str(
                            mis.get("Resolution")
                            or "Perbaiki konfigurasi sesuai praktik keamanan terbaik."
                        ),
                    )
                )
        return findings


class SyftAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="syft",
        display_name="Syft",
        category=ToolCategory.DEPENDENCIES,
        binary="syft",
        description="Pembuatan Software Bill of Materials (SBOM) dari direktori proyek atau image.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/anchore/syft",
        license_name="Apache-2.0",
        version_args=("version",),
        expected_version_markers=("syft",),
        install_hint="sudo apt install syft",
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
        return [binary_path, "scan", f"dir:{target.normalized}", "-o", "json", "-q"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        artifacts = data.get("artifacts") or []
        if not isinstance(artifacts, list) or not artifacts:
            return []
        sample = [
            f"{a.get('name')}@{a.get('version')}" for a in artifacts[:15] if isinstance(a, dict)
        ]
        return [
            create_finding(
                title=f"SBOM Inventory Generated ({len(artifacts)} components)",
                affected_asset=Path(target.normalized).name,
                location=target.normalized,
                discovery_tool=self.metadata.name,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence=", ".join(sample),
                description=f"Syft menginventarisasi {len(artifacts)} komponen perangkat lunak.",
                impact="Informasi inventaris supply chain untuk pemantauan CVE.",
                remediation="Simpan SBOM lokal dan audit secara berkala menggunakan Trivy/Grype/OSV-Scanner.",
            )
        ]


class OsvScannerAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="osv-scanner",
        display_name="OSV-Scanner",
        category=ToolCategory.DEPENDENCIES,
        binary="osv-scanner",
        description="Pemindaian kerentanan dependensi menggunakan basis data OSV resmi.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/google/osv-scanner",
        license_name="Apache-2.0",
        version_args=("--version",),
        install_hint="Pasang dari rilis resmi google/osv-scanner.",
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
        return [binary_path, "scan", "--format", "json", "-r", target.normalized]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for res in data.get("results") or []:
            src = (res.get("source") or {}).get("path", target.normalized)
            for pkg in res.get("packages") or []:
                p_info = pkg.get("package") or {}
                for vuln in pkg.get("vulnerabilities") or []:
                    vid = str(vuln.get("id", ""))
                    aliases = [str(a) for a in (vuln.get("aliases") or [])]
                    cves = [a for a in ([vid] + aliases) if a.startswith("CVE-")]
                    findings.append(
                        create_finding(
                            title=f"OSV Vulnerability: {p_info.get('name', 'pkg')} ({vid})",
                            affected_asset=Path(target.normalized).name,
                            location=f"{src} -> {p_info.get('name')}=={p_info.get('version')}",
                            discovery_tool=self.metadata.name,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            evidence=f"id={vid}, ecosystem={p_info.get('ecosystem', '-')}",
                            description=str(
                                vuln.get("summary") or f"Kerentanan {vid} tercatat di OSV."
                            ),
                            impact="Dependensi mengandung kerentanan yang diketahui publik.",
                            remediation="Perbarui paket ke versi yang sudah diperbaiki sesuai advisory OSV.",
                            cve_ids=cves,
                            cwe_ids=["CWE-1104"],
                        )
                    )
        return findings


class GrypeAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="grype",
        display_name="Grype",
        category=ToolCategory.DEPENDENCIES,
        binary="grype",
        description="Pemindaian kerentanan pada direktori, SBOM, dan container image.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/anchore/grype",
        license_name="Apache-2.0",
        version_args=("version",),
        install_hint="Pasang dari rilis resmi anchore/grype.",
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
        return [binary_path, f"dir:{target.normalized}", "-o", "json", "-q"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for match in data.get("matches") or []:
            vuln = match.get("vulnerability") or {}
            art = match.get("artifact") or {}
            vid = str(vuln.get("id", ""))
            findings.append(
                create_finding(
                    title=f"Grype Vulnerability: {art.get('name', 'pkg')} ({vid})",
                    affected_asset=Path(target.normalized).name,
                    location=f"{art.get('name')}=={art.get('version')}",
                    discovery_tool=self.metadata.name,
                    severity=map_severity_string(vuln.get("severity")),
                    confidence=Confidence.HIGH,
                    evidence=f"id={vid}, type={art.get('type', '-')}",
                    description=str(
                        vuln.get("description") or f"Kerentanan {vid} terdeteksi oleh Grype."
                    ),
                    impact="Risiko supply chain dari dependensi rentan.",
                    remediation="Upgrade komponen ke versi yang tidak rentan.",
                    cve_ids=[vid] if vid.startswith("CVE-") else [],
                    cwe_ids=["CWE-1104"],
                )
            )
        return findings


class PipAuditAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="pip-audit",
        display_name="pip-audit",
        category=ToolCategory.DEPENDENCIES,
        binary="pip-audit",
        description="Audit kerentanan dependensi Python berdasarkan basis data PyPI/OSV.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/pypa/pip-audit",
        license_name="Apache-2.0",
        version_args=("--version",),
        install_hint="Pasang di virtual environment pengembangan: pip install pip-audit",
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
        root = Path(target.normalized)
        req = root / "requirements.txt" if root.is_dir() else root
        if req.is_file() and req.suffix == ".txt":
            return [binary_path, "-r", str(req), "-f", "json"]
        return [binary_path, "-f", "json"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        deps = data.get("dependencies") if isinstance(data, dict) else data
        if not isinstance(deps, list):
            return []
        findings: list[Finding] = []
        for dep in deps:
            if not isinstance(dep, dict):
                continue
            for vuln in dep.get("vulns") or []:
                vid = str(vuln.get("id", ""))
                fixes = ", ".join(vuln.get("fix_versions") or []) or "belum tersedia"
                findings.append(
                    create_finding(
                        title=f"Python Dependency Vulnerability: {dep.get('name')} ({vid})",
                        affected_asset=Path(target.normalized).name,
                        location=f"{dep.get('name')}=={dep.get('version')}",
                        discovery_tool=self.metadata.name,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        evidence=f"id={vid}, fix_versions={fixes}",
                        description=str(
                            vuln.get("description") or f"Kerentanan {vid} pada paket Python."
                        ),
                        impact="Dependensi Python rentan meningkatkan risiko kompromi aplikasi.",
                        remediation=f"Perbarui {dep.get('name')} ke versi: {fixes}.",
                        cve_ids=[vid] if vid.startswith("CVE-") else [],
                        cwe_ids=["CWE-1104"],
                    )
                )
        return findings


class NpmAuditAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="npm-audit",
        display_name="npm audit",
        category=ToolCategory.DEPENDENCIES,
        binary="npm",
        description="Audit keamanan dependensi Node.js / npm (package-lock.json).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://docs.npmjs.com/cli/commands/npm-audit",
        license_name="Artistic-2.0",
        version_args=("--version",),
        install_hint="sudo apt install npm",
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
        return [binary_path, "audit", "--json", "--prefix", target.normalized]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        if not (Path(target.normalized) / "package-lock.json").is_file():
            return []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for pkg, info in (data.get("vulnerabilities") or {}).items():
            if not isinstance(info, dict):
                continue
            findings.append(
                create_finding(
                    title=f"npm Vulnerability: {pkg}",
                    affected_asset=Path(target.normalized).name,
                    location=f"package-lock.json -> {pkg}",
                    discovery_tool=self.metadata.name,
                    severity=map_severity_string(info.get("severity")),
                    confidence=Confidence.HIGH,
                    evidence=f"range={info.get('range', '-')}",
                    description=f"npm audit melaporkan kerentanan pada paket {pkg}.",
                    impact="Risiko rantai pasok pada dependensi JavaScript.",
                    remediation="Perbarui paket ke versi aman dan verifikasi ulang dengan `npm audit`.",
                    cwe_ids=["CWE-1104"],
                )
            )
        return findings


class ComposerAuditAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="composer-audit",
        display_name="Composer audit",
        category=ToolCategory.DEPENDENCIES,
        binary="composer",
        description="Audit keamanan dependensi PHP (composer.lock).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://getcomposer.org/doc/03-cli.md#audit",
        license_name="MIT",
        version_args=("--version",),
        expected_version_markers=("composer",),
        install_hint="sudo apt install composer",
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
        return [
            binary_path,
            "audit",
            "--format=json",
            "--working-dir",
            target.normalized,
            "--no-interaction",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        if not (Path(target.normalized) / "composer.lock").is_file():
            return []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for pkg, advisories in (data.get("advisories") or {}).items():
            if not isinstance(advisories, list):
                continue
            for adv in advisories:
                cve = str(adv.get("cve") or "")
                findings.append(
                    create_finding(
                        title=f"PHP Dependency Advisory: {pkg}",
                        affected_asset=Path(target.normalized).name,
                        location=f"composer.lock -> {pkg}",
                        discovery_tool=self.metadata.name,
                        severity=map_severity_string(adv.get("severity")),
                        confidence=Confidence.HIGH,
                        evidence=str(adv.get("title", "")),
                        description=str(adv.get("title", f"Advisory keamanan pada {pkg}.")),
                        impact="Risiko rantai pasok pada dependensi PHP.",
                        remediation="Perbarui dependensi PHP ke versi yang telah dipatch.",
                        cve_ids=[cve] if cve.startswith("CVE-") else [],
                        cwe_ids=["CWE-1104"],
                    )
                )
        return findings
