"""Read-only update inventory manager with explicit package mappings and honest status reporting."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from antxs import __version__
from antxs.core.models import ToolInfo, ToolStatus, UpdateHistoryEntry, UpdateItemStatus
from antxs.core.version_utils import is_placeholder_version
from antxs.database.manager import DatabaseManager
from antxs.intelligence.catalog import INTELLIGENCE_VERSION
from antxs.updates.package_map import (
    ToolPackageMapping,
    get_package_mapping,
    query_dpkg_owner,
    query_dpkg_version,
)


def verify_sha256(file_path: Path, expected_sha256: str) -> bool:
    """Verify SHA-256 digest of a downloaded release or database artifact."""
    expected = expected_sha256.strip().lower()
    if len(expected) != 64:
        return False
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest() == expected


def _resolve_tool_packaging(
    tool: ToolInfo,
) -> tuple[str | None, str | None, str | None, str | None, str | None, str | None]:
    """Return (executable, subcommand, pkg_manager, pkg_name, recommended_cmd, mapping_note).

    Strictly prevents fabricating generic `sudo apt install --only-upgrade <tool.name>`
    commands for tools lacking an explicit verified APT package mapping.
    """
    mapping: ToolPackageMapping | None = get_package_mapping(tool.name)
    executable = tool.binary or (mapping.executable_name if mapping else None)
    subcommand = tool.subcommand or (mapping.subcommand if mapping else None)

    # Check live dpkg ownership when a binary path exists on Linux (skip if already resolved via detect_all)
    if tool.package_manager == "apt" and tool.package_name and tool.package_version:
        dpkg_owner: str | None = tool.package_name
    else:
        dpkg_owner = query_dpkg_owner(tool.binary_path) if tool.binary_path else None

    if tool.status == ToolStatus.MISSING:
        if mapping is not None:
            return (
                executable,
                subcommand,
                mapping.package_manager,
                mapping.package_name,
                mapping.verified_install_command,
                mapping.notes,
            )
        return (
            executable,
            subcommand,
            "unknown",
            None,
            "Tidak ada mapping paket terverifikasi; periksa dokumentasi resmi sebelum memasang.",
            "Alat belum memiliki mapping package manager terverifikasi di ANTXS.",
        )

    # Installed tool path (AVAILABLE / RESTRICTED / WRONG_BINARY)
    if tool.status == ToolStatus.WRONG_BINARY:
        expected_note = f"Binary terdeteksi bukan {tool.display_name} yang diharapkan. " + (
            f"Instal paket resmi: {mapping.verified_install_command}"
            if mapping and mapping.verified_install_command
            else "Periksa PATH sistem."
        )
        return (
            executable,
            subcommand,
            mapping.package_manager if mapping else "unknown",
            mapping.package_name if mapping else None,
            mapping.verified_install_command if mapping else None,
            expected_note,
        )

    if mapping is not None:
        if mapping.package_manager == "apt" and mapping.package_name:
            # Verify the installed binary isn't actually a non-APT custom binary
            if tool.binary_path and not tool.binary_path.startswith(
                ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")
            ):
                return (
                    executable,
                    subcommand,
                    "custom_or_local",
                    None,
                    "Binary berada di luar direktori APT sistem; perbarui sesuai sumber instalasi aslinya.",
                    f"Path {tool.binary_path} tidak terkonfirmasi milik paket APT `{mapping.package_name}`.",
                )
            if dpkg_owner and dpkg_owner != mapping.package_name:
                return (
                    executable,
                    subcommand,
                    "apt",
                    dpkg_owner,
                    f"sudo apt update && sudo apt install --only-upgrade {dpkg_owner}",
                    f"Binary dimiliki oleh paket APT `{dpkg_owner}` (bukan `{mapping.package_name}`).",
                )
            return (
                executable,
                subcommand,
                "apt",
                mapping.package_name,
                mapping.verified_upgrade_command,
                mapping.notes,
            )
        # Verified non-APT mapping (pipx / gem / github_release)
        if dpkg_owner:
            # Distro packaged it separately via APT even though default upstream is non-APT
            return (
                executable,
                subcommand,
                "apt",
                dpkg_owner,
                f"sudo apt update && sudo apt install --only-upgrade {dpkg_owner}",
                f"Binary terkelola oleh paket APT sistem `{dpkg_owner}`.",
            )
        return (
            executable,
            subcommand,
            mapping.package_manager,
            mapping.package_name,
            mapping.verified_upgrade_command,
            mapping.notes,
        )

    # Unmapped tool: only emit apt command if dpkg genuinely owns the binary path!
    if dpkg_owner:
        return (
            executable,
            subcommand,
            "apt",
            dpkg_owner,
            f"sudo apt update && sudo apt install --only-upgrade {dpkg_owner}",
            f"Mapping lokal tidak tersedia, tetapi dpkg mengonfirmasi kepemilikan paket `{dpkg_owner}`.",
        )

    return (
        executable,
        subcommand,
        "unknown",
        None,
        None,
        "Mapping package manager belum terverifikasi; perintah upgrade APT otomatis tidak dibuat.",
    )


def _classify_installed_version(tool: ToolInfo) -> tuple[str | None, str, bool, str | None]:
    """Return (clean_version, version_status, version_verified, reason)."""
    if tool.status == ToolStatus.MISSING:
        return (
            None,
            "missing",
            False,
            tool.status_reason or "Binary tidak ditemukan di PATH sistem.",
        )
    if tool.version_status == "timeout":
        return None, "timeout", False, tool.status_reason or "Probe versi timeout."
    if tool.version_status == "restricted" or (
        tool.status == ToolStatus.RESTRICTED and tool.version_status != "timeout"
    ):
        return None, "restricted", False, tool.status_reason or "Eksekusi binary dibatasi."
    if tool.version_status == "placeholder" or (
        tool.version is not None and is_placeholder_version(tool.version)
    ):
        raw_hint = tool.raw_version_output or tool.version
        return (
            None,
            "placeholder",
            False,
            f"Binary melaporkan string placeholder ({raw_hint!r}), bukan versi rilis terverifikasi.",
        )
    if not tool.version or not tool.version_verified:
        return (
            None,
            "unavailable",
            False,
            tool.status_reason or "Informasi versi binary tidak tersedia atau belum terverifikasi.",
        )
    return tool.version, "verified", True, None


class UpdateManager:
    """Separates local inventory checks from actual online update checks.

    Guarantees:
    - Never claims any component is `up_to_date` without actually checking upstream latest version.
    - Never generates generic `apt install --only-upgrade <tool>` commands without verified mappings.
    - Never treats placeholder strings ("dev", "[not provided]", build-process strings) as verified versions.
    - Never performs hidden network requests or automatic external tool updates.
    """

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def check_updates(
        self, tools: list[ToolInfo], *, offline: bool = True
    ) -> list[UpdateItemStatus]:
        """Build an honest local inventory report (never performs automatic online checks)."""
        check_mode = "local_inventory" if offline else "online_check_not_performed"
        items: list[UpdateItemStatus] = [
            UpdateItemStatus(
                component="antxs",
                executable_name="antxs",
                package_manager="local",
                package_name="antxs",
                category="application",
                check_mode=check_mode,
                current_version=__version__,
                version_status="verified",
                version_verified=True,
                latest_version=None,
                latest_version_checked=False,
                status="local_only_not_checked",
                official_source="Local Release Distribution (no auto-upload / no hidden sync)",
                recommended_command="Verifikasi artefak rilis lokal dan SHA256SUMS sebelum upgrade.",
                notes=("Inventaris lokal saja: versi terbaru ANTXS belum diperiksa secara online."),
            ),
            UpdateItemStatus(
                component="owasp-intelligence-catalog",
                package_manager="bundled",
                package_name="antxs",
                category="intelligence",
                check_mode=check_mode,
                current_version=INTELLIGENCE_VERSION,
                version_status="verified",
                version_verified=True,
                latest_version=None,
                latest_version_checked=False,
                status="local_only_not_checked",
                official_source="https://owasp.org/Top10/2025/ | https://owasp.org/www-project-asvs/",
                recommended_command="Perbarui paket antxs atau impor katalog resmi ber-SHA256.",
                notes=(
                    "Katalog lokal terbundel (OWASP Top 10:2025, ASVS 5.0.0, API Top 10:2023); "
                    "versi terbaru belum diperiksa secara online."
                ),
            ),
        ]

        # Check Nuclei templates directory presence separately from Nuclei binary
        nuclei_templates_paths = [
            Path.home() / "nuclei-templates",
            Path("/usr/share/nuclei-templates"),
        ]
        found_templates = next((p for p in nuclei_templates_paths if p.is_dir()), None)
        items.append(
            UpdateItemStatus(
                component="nuclei-templates",
                executable_name="nuclei",
                subcommand="-update-templates",
                package_manager="projectdiscovery_templates",
                package_name="nuclei-templates",
                category="templates",
                check_mode=check_mode,
                current_version=str(found_templates) if found_templates else None,
                version_status="present_unversioned" if found_templates else "missing",
                version_verified=False,
                latest_version=None,
                latest_version_checked=False,
                status="local_only_not_checked" if found_templates else "templates_missing",
                official_source="https://github.com/projectdiscovery/nuclei-templates",
                recommended_command="nuclei -update-templates  # Jalankan hanya dengan persetujuan Anda",
                notes=(
                    "Direktori template ditemukan lokal, tetapi kesegaran template belum diperiksa secara online."
                    if found_templates
                    else "Direktori template lokal belum ditemukan; pembaruan memerlukan koneksi keluar eksplisit."
                ),
            )
        )

        # External tools (never auto-upgraded, never fabricated apt commands)
        for tool in tools:
            if tool.is_builtin or tool.status in {
                ToolStatus.EXCLUDED_POLICY,
                ToolStatus.EXTENDED_STUB,
            }:
                continue

            executable, subcommand, pkg_manager, pkg_name, rec_cmd, mapping_note = (
                _resolve_tool_packaging(tool)
            )
            clean_ver, ver_status, ver_verified, ver_reason = _classify_installed_version(tool)

            # Query verified OS package version separately if dpkg owns this package
            pkg_version = tool.package_version
            if (
                not pkg_version
                and pkg_manager == "apt"
                and pkg_name
                and tool.status != ToolStatus.MISSING
            ):
                pkg_version = query_dpkg_version(pkg_name)

            # Determine honest status (NEVER `up_to_date` without actual online check!)
            if tool.status == ToolStatus.MISSING:
                status = "missing"
            elif tool.status == ToolStatus.WRONG_BINARY:
                status = "wrong_binary"
            elif ver_status == "timeout":
                status = "version_timeout"
            elif ver_status == "restricted":
                status = "restricted"
            elif ver_status == "placeholder":
                status = "version_placeholder"
            elif ver_status == "unavailable":
                status = "version_unavailable"
            elif pkg_manager == "unknown" or pkg_name is None:
                status = "unmapped_package"
            elif not offline:
                status = "manual_required"
            else:
                status = "local_only_not_checked"

            note_parts = [p for p in (ver_reason, mapping_note) if p]
            if pkg_version and ver_status in {
                "placeholder",
                "unavailable",
                "timeout",
                "restricted",
            }:
                note_parts.append(f"Versi paket OS (dpkg `{pkg_name}`): {pkg_version}.")
            if status in {"local_only_not_checked", "manual_required"}:
                note_parts.append("Versi terbaru upstream belum diperiksa secara online.")

            category = "os_package" if pkg_manager == "apt" else "tool"
            items.append(
                UpdateItemStatus(
                    component=tool.name,
                    executable_name=executable,
                    subcommand=subcommand,
                    package_manager=pkg_manager,
                    package_name=pkg_name,
                    category=category,
                    check_mode=check_mode,
                    current_version=clean_ver,
                    package_version=pkg_version,
                    version_status=ver_status,
                    version_verified=ver_verified,
                    latest_version=None,
                    latest_version_checked=False,
                    status=status,
                    official_source=tool.official_source,
                    recommended_command=rec_cmd,
                    notes=" ".join(note_parts) if note_parts else None,
                )
            )

        self.db.record_update_event(
            UpdateHistoryEntry(
                entry_id=f"upd-{uuid.uuid4().hex[:10]}",
                action="check_local_inventory" if offline else "check_online_unavailable",
                component="all",
                from_version=__version__,
                to_version=None,
                status="local_inventory_checked" if offline else "online_check_not_performed",
                details=f"Inventarisasi lokal {len(items)} komponen (versi terbaru upstream tidak diperiksa).",
            )
        )
        return items

    def get_history(self, *, limit: int = 50) -> list[UpdateHistoryEntry]:
        return self.db.list_update_history(limit=limit)
