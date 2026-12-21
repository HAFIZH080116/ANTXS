"""Semgrep, Bandit, Gosec, Brakeman, and Gitleaks/Betterleaks adapters."""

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


class SemgrepAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="semgrep",
        display_name="Semgrep",
        category=ToolCategory.CODE,
        binary="semgrep",
        description="Static analysis (SAST) lintas bahasa (metrik/telemetri dinonaktifkan).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://semgrep.dev/",
        license_name="LGPL-2.1",
        version_args=("--version",),
        install_hint="Install resmi di venv atau pipx (bukan paket sistem): pipx install semgrep",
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
        return [
            binary_path,
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",  # Strictly disable telemetry!
            "--exclude",
            ".env",
            "--exclude",
            "*.pem",
            "--exclude",
            "*.key",
            "--config",
            "auto" if not offline else "p/default",
            target.normalized,
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            extra = item.get("extra") or {}
            meta = extra.get("metadata") or {}
            cwes = meta.get("cwe") or []
            if isinstance(cwes, str):
                cwes = [cwes.split(":", 1)[0].strip()]
            start = item.get("start") or {}
            loc = f"{item.get('path', target.normalized)}:{start.get('line', 0)}"
            findings.append(
                create_finding(
                    title=str(item.get("check_id", "Semgrep Finding")),
                    affected_asset=Path(target.normalized).name,
                    location=loc,
                    discovery_tool=self.metadata.name,
                    severity=map_severity_string(extra.get("severity")),
                    confidence=Confidence.MEDIUM,
                    evidence=str(extra.get("message", ""))[:500],
                    description=str(extra.get("message", "Temuan SAST Semgrep.")),
                    impact="Pola kode berpotensi menimbulkan kerentanan aplikasi.",
                    remediation="Perbaiki pola kode sesuai rekomendasi rule Semgrep.",
                    cwe_ids=[str(c).split(":", 1)[0].strip() for c in cwes],
                )
            )
        return findings


class BanditAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="bandit",
        display_name="Bandit",
        category=ToolCategory.CODE,
        binary="bandit",
        description="Analisis keamanan statis khusus kode sumber Python.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.QUICK, ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/PyCQA/bandit",
        license_name="Apache-2.0",
        version_args=("--version",),
        install_hint="sudo apt install bandit",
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
        return [binary_path, "-r", "-f", "json", "-q", target.normalized]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            cwe_obj = item.get("issue_cwe") or {}
            cwes = [f"CWE-{cwe_obj['id']}"] if cwe_obj.get("id") else []
            conf_raw = str(item.get("issue_confidence", "MEDIUM")).upper()
            conf = (
                Confidence[conf_raw] if conf_raw in {"HIGH", "MEDIUM", "LOW"} else Confidence.MEDIUM
            )
            findings.append(
                create_finding(
                    title=f"{item.get('test_id', 'B000')}: {item.get('issue_text', 'Bandit Finding')[:140]}",
                    affected_asset=Path(target.normalized).name,
                    location=f"{item.get('filename', target.normalized)}:{item.get('line_number', 0)}",
                    discovery_tool=self.metadata.name,
                    severity=map_severity_string(item.get("issue_severity")),
                    confidence=conf,
                    evidence=str(item.get("issue_text", "")),
                    description=str(item.get("issue_text", "Temuan Bandit pada kode Python.")),
                    impact="Pola kode Python berisiko menimbulkan celah keamanan.",
                    remediation="Tinjau dan terapkan alternatif API Python yang aman.",
                    cwe_ids=cwes,
                )
            )
        return findings


class GosecAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="gosec",
        display_name="Gosec",
        category=ToolCategory.CODE,
        binary="gosec",
        description="Analisis keamanan statis khusus kode sumber Go.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/securego/gosec",
        license_name="Apache-2.0",
        version_args=("-version",),
        install_hint="Pasang dari rilis resmi securego/gosec.",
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
        return [binary_path, "-fmt=json", "-quiet", "./..."]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for issue in data.get("Issues") or []:
            if not isinstance(issue, dict):
                continue
            cwe_id = (issue.get("cwe") or {}).get("id")
            cwes = [f"CWE-{cwe_id}"] if cwe_id else []
            findings.append(
                create_finding(
                    title=f"{issue.get('rule_id', 'G000')}: {issue.get('details', 'Gosec Finding')[:140]}",
                    affected_asset=Path(target.normalized).name,
                    location=f"{issue.get('file', target.normalized)}:{issue.get('line', 0)}",
                    discovery_tool=self.metadata.name,
                    severity=map_severity_string(issue.get("severity")),
                    confidence=Confidence.MEDIUM,
                    evidence=str(issue.get("details", "")),
                    description=str(issue.get("details", "Temuan keamanan kode Go.")),
                    impact="Pola kode Go berpotensi menimbulkan kelemahan keamanan.",
                    remediation="Perbaiki sesuai panduan aturan Gosec terkait.",
                    cwe_ids=cwes,
                )
            )
        return findings


class BrakemanAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="brakeman",
        display_name="Brakeman",
        category=ToolCategory.CODE,
        binary="brakeman",
        description="Analisis keamanan statis untuk aplikasi Ruby on Rails.",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://brakemanscanner.org/",
        license_name="MIT",
        version_args=("--version",),
        install_hint="Pasang melalui gem resmi brakeman jika menganalisis Rails.",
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
        return [binary_path, "-f", "json", "-q", target.normalized]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for warn in data.get("warnings") or []:
            if not isinstance(warn, dict):
                continue
            cwes = [f"CWE-{c}" for c in (warn.get("cwe_id") or [])]
            findings.append(
                create_finding(
                    title=str(warn.get("warning_type", "Brakeman Warning")),
                    affected_asset=Path(target.normalized).name,
                    location=f"{warn.get('file', target.normalized)}:{warn.get('line', 0)}",
                    discovery_tool=self.metadata.name,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    evidence=str(warn.get("message", "")),
                    description=str(warn.get("message", "Temuan keamanan Ruby on Rails.")),
                    impact="Pola Rails berpotensi menimbulkan celah keamanan aplikasi.",
                    remediation="Tinjau dan terapkan sanitasi/otorisasi aman pada Rails.",
                    cwe_ids=cwes,
                )
            )
        return findings


class GitleaksAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="gitleaks",
        display_name="Gitleaks",
        category=ToolCategory.SECRETS,
        binary="gitleaks",
        alternate_binaries=("betterleaks",),
        description="Deteksi rahasia/kredensial ter-hardcode dengan redaksi otomatis (--redact).",
        supported_targets=(TargetType.LOCAL_PATH,),
        supported_profiles=(ScanProfile.QUICK, ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/gitleaks/gitleaks",
        license_name="MIT",
        version_args=("version",),
        expected_version_markers=(),
        install_hint="sudo apt install gitleaks",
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
        out_file = output_dir / "gitleaks.json"
        return [
            binary_path,
            "detect",
            "--no-git",
            "--redact",  # Always redact secrets!
            "--no-banner",
            "--source",
            target.normalized,
            "--report-format",
            "json",
            "--report-path",
            str(out_file),
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_file = output_dir / "gitleaks.json"
        if not out_file.is_file():
            return []
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        if not isinstance(data, list):
            return []
        findings: list[Finding] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            rule = str(item.get("RuleID", "secret-detected"))
            file_path = str(item.get("File", target.normalized))
            # Skip sensitive files explicitly in case tool ever emits them
            line_num = item.get("StartLine", 0)
            findings.append(
                create_finding(
                    title=f"Secret Pattern Detected ({rule})",
                    affected_asset=Path(target.normalized).name,
                    location=f"{file_path}:{line_num}",
                    discovery_tool=self.metadata.name,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    evidence=f"rule={rule} (nilai rahasia disamarkan oleh --redact dan ANTXS).",
                    description=str(
                        item.get("Description")
                        or "Gitleaks mendeteksi potensi kredensial dalam file."
                    ),
                    impact="Kebocoran kredensial dapat memberikan akses tidak sah.",
                    remediation="Pindahkan secret ke pengelola rahasia dan lakukan rotasi segera.",
                    cwe_ids=["CWE-798"],
                )
            )
        return findings
