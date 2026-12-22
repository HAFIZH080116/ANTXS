"""Abstract ToolAdapter contract with safe detection and shell=False execution."""

from __future__ import annotations

import abc
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from antxs.core.exceptions import ScanCancelledError
from antxs.core.models import (
    Finding,
    ResolvedTarget,
    ScanProfile,
    TargetType,
    ToolCategory,
    ToolExecutionResult,
    ToolInfo,
    ToolStatus,
)
from antxs.core.subprocess_runner import run_safe_subprocess
from antxs.core.version_utils import parse_tool_version
from antxs.updates.package_map import (
    get_package_mapping,
    query_dpkg_owner,
    query_dpkg_version,
)


@dataclass(frozen=True)
class ToolMetadata:
    """Static definition of an external tool adapter."""

    name: str
    display_name: str
    category: ToolCategory
    binary: str
    description: str
    supported_targets: tuple[TargetType, ...]
    supported_profiles: tuple[ScanProfile, ...]
    output_format: str
    official_source: str
    license_name: str
    alternate_binaries: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    expected_version_markers: tuple[str, ...] = ()
    forbidden_version_markers: tuple[str, ...] = ()
    requires_root: bool = False
    install_hint: str | None = None
    safe_for_offline: bool = False
    extra_notes: dict[str, str] = field(default_factory=dict)


class ToolAdapter(abc.ABC):
    """Independent, replaceable adapter for one security assessment tool."""

    metadata: ToolMetadata

    def find_binary(self) -> str | None:
        """Locate the tool binary on PATH checking primary and alternate names."""
        for candidate in (self.metadata.binary, *self.metadata.alternate_binaries):
            found = shutil.which(candidate)
            if found:
                return found
        return None

    def detect(
        self,
        *,
        dpkg_owners: dict[str, str] | None = None,
        dpkg_versions: dict[str, str] | None = None,
    ) -> ToolInfo:
        """Inspect binary availability, compatibility, package ownership, and verified version safely."""
        mapping = get_package_mapping(self.metadata.name)
        binary_path = self.find_binary()
        if not binary_path:
            return ToolInfo(
                name=self.metadata.name,
                display_name=self.metadata.display_name,
                category=self.metadata.category,
                binary=mapping.executable_name if mapping else self.metadata.binary,
                subcommand=mapping.subcommand if mapping else None,
                package_manager=mapping.package_manager if mapping else None,
                package_name=mapping.package_name if mapping else None,
                version=None,
                version_status="missing",
                version_source="none",
                version_verified=False,
                status=ToolStatus.MISSING,
                supported_targets=list(self.metadata.supported_targets),
                supported_profiles=list(self.metadata.supported_profiles),
                description=self.metadata.description,
                output_format=self.metadata.output_format,
                official_source=self.metadata.official_source,
                license_name=self.metadata.license_name,
                requires_root=self.metadata.requires_root,
                status_reason="Binary tidak ditemukan di PATH sistem.",
                install_hint=(
                    mapping.verified_install_command if mapping else self.metadata.install_hint
                ),
            )

        # Verify actual executable health & guard against wrong binary collisions (e.g., Python httpx)
        status = ToolStatus.AVAILABLE
        status_reason: str | None = None
        version: str | None = None
        version_status = "unavailable"
        version_source = "none"
        version_verified = False
        raw_version_output: str | None = None

        # Detect OS package ownership/version separately (read-only) without overriding self-report status
        dpkg_owner = (
            dpkg_owners.get(binary_path)
            if dpkg_owners is not None
            else query_dpkg_owner(binary_path)
        )
        pkg_manager = mapping.package_manager if mapping else ("apt" if dpkg_owner else None)
        pkg_name = mapping.package_name if mapping else dpkg_owner
        if dpkg_owner and mapping and mapping.package_manager != "apt":
            # Binary is actually owned by an OS package despite non-apt default hint
            pkg_manager = "apt"
            pkg_name = dpkg_owner

        def _lookup_pkg_ver(name: str) -> str | None:
            if dpkg_versions is not None:
                return dpkg_versions.get(name)
            return query_dpkg_version(name)

        if dpkg_owner and (
            mapping is None
            or mapping.package_manager != "apt"
            or dpkg_owner == mapping.package_name
        ):
            package_version = _lookup_pkg_ver(dpkg_owner)
        else:
            package_version = None

        try:
            res = run_safe_subprocess(
                [binary_path, *self.metadata.version_args],
                timeout=8.0,
                isolate_home=True,
            )
            combined = f"{res.stdout}\n{res.stderr}".strip()
            combined_low = combined.lower()

            if res.timed_out:
                status = ToolStatus.RESTRICTED
                version_status = "timeout"
                status_reason = "Probe versi timeout (>8s); periksa apakah tool memerlukan jaringan, JVM, atau izin tambahan."
            elif "operation not permitted" in combined_low or "permission denied" in combined_low:
                status = ToolStatus.RESTRICTED
                version_status = "restricted"
                status_reason = (
                    "Binary terpasang tetapi eksekusi dibatasi oleh izin/sandbox saat ini."
                )
            elif any(m.lower() in combined_low for m in self.metadata.forbidden_version_markers):
                status = ToolStatus.WRONG_BINARY
                version_status = "unavailable"
                status_reason = (
                    f"Binary {binary_path} bukan {self.metadata.display_name} yang diharapkan."
                )
            elif (
                self.metadata.expected_version_markers
                and not any(
                    m.lower() in combined_low for m in self.metadata.expected_version_markers
                )
                and res.returncode != 0
            ):
                status = ToolStatus.WRONG_BINARY
                version_status = "unavailable"
                status_reason = f"Output versi {Path(binary_path).name} tidak cocok dengan {self.metadata.display_name}."
            else:
                parsed = parse_tool_version(combined)
                version = parsed.version
                version_status = parsed.status
                raw_version_output = parsed.raw_value
                if parsed.status == "verified" and parsed.version:
                    version_source = "binary"
                    version_verified = True
                else:
                    version_source = "none"
                    version_verified = False
                    status_reason = parsed.reason
        except Exception as exc:
            status = ToolStatus.RESTRICTED
            version_status = "restricted"
            status_reason = f"Gagal memverifikasi versi: {exc}"

        return ToolInfo(
            name=self.metadata.name,
            display_name=self.metadata.display_name,
            category=self.metadata.category,
            binary=Path(binary_path).name,
            binary_path=binary_path,
            subcommand=mapping.subcommand if mapping else None,
            package_manager=pkg_manager,
            package_name=pkg_name,
            package_version=package_version,
            version=version,
            version_status=version_status,
            version_source=version_source,
            version_verified=version_verified,
            raw_version_output=raw_version_output,
            status=status,
            supported_targets=list(self.metadata.supported_targets),
            supported_profiles=list(self.metadata.supported_profiles),
            description=self.metadata.description,
            output_format=self.metadata.output_format,
            official_source=self.metadata.official_source,
            license_name=self.metadata.license_name,
            requires_root=self.metadata.requires_root,
            status_reason=status_reason,
            install_hint=(
                mapping.verified_install_command if mapping else self.metadata.install_hint
            ),
        )

    @abc.abstractmethod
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
        """Build a safe, non-destructive shell=False argument list."""

    @abc.abstractmethod
    def parse_output(
        self,
        stdout: str,
        stderr: str,
        *,
        target: ResolvedTarget,
        output_dir: Path,
    ) -> list[Finding]:
        """Parse tool output into normalized ANTXS Finding instances safely."""

    def get_working_dir(self, target: ResolvedTarget) -> Path | None:
        """Return optional validated working directory for adapters scanning relative paths."""
        return None

    def execute(
        self,
        target: ResolvedTarget,
        *,
        profile: ScanProfile = ScanProfile.STANDARD,
        timeout: float = 60.0,
        rate_limit_rps: float = 2.0,
        offline: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> ToolExecutionResult:
        """Detect, invoke safely inside an isolated temp output dir, and parse results."""
        info = self.detect()
        if info.status != ToolStatus.AVAILABLE or not info.binary_path:
            return ToolExecutionResult(
                tool_name=self.metadata.name,
                tool_version=info.version,
                success=True,
                skipped=True,
                warnings=[info.status_reason or f"{self.metadata.display_name} tidak tersedia."],
            )

        if offline and not self.metadata.safe_for_offline:
            return ToolExecutionResult(
                tool_name=self.metadata.name,
                tool_version=info.version,
                success=True,
                skipped=True,
                warnings=[f"Mode offline aktif; {self.metadata.display_name} dilewati."],
            )

        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix=f"antxs-{self.metadata.name}-") as tmp:
            out_dir = Path(tmp)
            try:
                cmd = self.build_command(
                    info.binary_path,
                    target,
                    profile=profile,
                    output_dir=out_dir,
                    rate_limit_rps=rate_limit_rps,
                    offline=offline,
                )
            except Exception as exc:
                return ToolExecutionResult(
                    tool_name=self.metadata.name,
                    tool_version=info.version,
                    success=False,
                    duration_seconds=round(time.monotonic() - start, 3),
                    error_message=f"Gagal menyusun perintah {self.metadata.display_name}: {exc}",
                )

            work_dir = self.get_working_dir(target)
            if work_dir is not None and not work_dir.is_dir():
                return ToolExecutionResult(
                    tool_name=self.metadata.name,
                    tool_version=info.version,
                    success=False,
                    duration_seconds=round(time.monotonic() - start, 3),
                    error_message=f"Direktori target tidak valid atau tidak ditemukan: {work_dir}",
                )

            try:
                res = run_safe_subprocess(
                    cmd,
                    timeout=timeout,
                    cwd=work_dir,
                    isolate_home=True,
                    cancel_event=cancel_event,
                )
            except ScanCancelledError:
                raise
            except Exception as exc:
                return ToolExecutionResult(
                    tool_name=self.metadata.name,
                    tool_version=info.version,
                    success=False,
                    duration_seconds=round(time.monotonic() - start, 3),
                    error_message=f"Gagal menjalankan {self.metadata.display_name}: {exc}",
                )

            warnings: list[str] = []
            if res.timed_out:
                warnings.append(
                    f"{self.metadata.display_name} mencapai batas timeout ({timeout}s)."
                )
            if res.truncated:
                warnings.append(
                    f"Output {self.metadata.display_name} dipotong karena melebihi batas ukuran aman."
                )

            try:
                findings = self.parse_output(
                    res.stdout, res.stderr, target=target, output_dir=out_dir
                )
            except Exception as exc:
                return ToolExecutionResult(
                    tool_name=self.metadata.name,
                    tool_version=info.version,
                    success=False,
                    duration_seconds=round(time.monotonic() - start, 3),
                    error_message=f"Output {self.metadata.display_name} tidak dapat diparse: {exc}",
                    warnings=warnings,
                )

            success = not res.timed_out and res.returncode in {0, 1, 2}
            error_msg = None
            if not success and not findings:
                err_tail = (res.stderr or res.stdout).strip()[:300]
                error_msg = (
                    f"{self.metadata.display_name} selesai dengan kode {res.returncode}: {err_tail}"
                    if not res.timed_out
                    else f"{self.metadata.display_name} timeout setelah {timeout} detik."
                )

            return ToolExecutionResult(
                tool_name=self.metadata.name,
                tool_version=info.version,
                success=success or bool(findings),
                duration_seconds=round(time.monotonic() - start, 3),
                findings=findings,
                error_message=error_msg,
                warnings=warnings,
                metadata={"returncode": res.returncode},
            )
