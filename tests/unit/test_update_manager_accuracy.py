"""Regression tests for Update Manager accuracy, version parsing, and package mappings."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from antxs.adapters.recon.nmap import NmapAdapter
from antxs.cli.app import app
from antxs.core.models import (
    ScanProfile,
    TargetType,
    ToolCategory,
    ToolInfo,
    ToolStatus,
)
from antxs.core.subprocess_runner import SubprocessResult
from antxs.core.version_utils import parse_tool_version
from antxs.database.manager import DatabaseManager
from antxs.updates.manager import UpdateManager
from antxs.updates.package_map import PACKAGE_MAPPINGS


def _make_tool(
    name: str,
    *,
    binary: str | None = None,
    binary_path: str | None = None,
    version: str | None = None,
    version_status: str = "verified",
    version_verified: bool = True,
    raw_version_output: str | None = None,
    status: ToolStatus = ToolStatus.AVAILABLE,
    status_reason: str | None = None,
) -> ToolInfo:
    return ToolInfo(
        name=name,
        display_name=name,
        category=ToolCategory.WEB,
        binary=binary or name,
        binary_path=binary_path,
        version=version,
        version_status=version_status,
        version_source="binary" if version_verified else "none",
        version_verified=version_verified,
        raw_version_output=raw_version_output,
        status=status,
        supported_targets=[TargetType.DOMAIN],
        supported_profiles=[ScanProfile.QUICK],
        description=f"Test tool {name}",
        status_reason=status_reason,
    )


def test_parse_tool_version_rejects_placeholders_and_runtime_versions() -> None:
    # Real Kali trivy output
    trivy = parse_tool_version("Version: dev\n")
    assert trivy.version is None
    assert trivy.status == "placeholder"

    # Real Kali syft output (MUST NOT grab go1.27.1 or schema 16.1.11!)
    syft_out = (
        "Application:   syft\n"
        "Version:       [not provided]\n"
        "BuildDate:     [not provided]\n"
        "Platform:      linux/amd64\n"
        "GoVersion:     go1.27.1\n"
        "SchemaVersion: 16.1.11\n"
    )
    syft = parse_tool_version(syft_out)
    assert syft.version is None
    assert syft.status == "placeholder"

    # Real Kali gitleaks output
    gitleaks = parse_tool_version("version is set by build process\n")
    assert gitleaks.version is None
    assert gitleaks.status == "placeholder"

    # Generic placeholders
    for raw in ("dev", "devel", "0.0.0-dev", "unknown", "N/A", "Version: snapshot"):
        parsed = parse_tool_version(raw)
        assert parsed.version is None, f"Should reject placeholder {raw!r}"
        assert parsed.status == "placeholder", raw

    # Empty output -> unavailable (not placeholder)
    empty = parse_tool_version("   \n")
    assert empty.version is None
    assert empty.status == "unavailable"


def test_parse_tool_version_extracts_verified_real_outputs() -> None:
    assert parse_tool_version("WhatWeb version 0.6.4 ( https://example.org/ )").version == "0.6.4"
    assert (
        parse_tool_version("		2.1.5\n		OpenSSL 3.6.5 29 Sep 2026\n").version == "2.1.5"
    )
    assert (
        parse_tool_version(
            "Composer version 2.11.1 2026-10-30 14:52:10\nPHP version 8.4.27"
        ).version
        == "2.11.1"
    )
    assert parse_tool_version("12.2.0\n").version == "12.2.0"
    assert (
        parse_tool_version("[ Press ENTER to continue, or CTRL+C to cancel ]3.1.7\n").version
        == "3.1.7"
    )
    assert parse_tool_version("[INF] Nuclei Engine Version: v3.11.1\n").version == "3.11.1"
    assert parse_tool_version("[INF] Current Version: v2.17.0\n").version == "2.17.0"
    # ANSI-colored testssl output must yield 3.2.4, NOT OpenSSL 3.6.5 or bash 5.3.15
    testssl_out = (
        "  \x1b[1mtestssl\x1b[m version \x1b[1m3.2.4\x1b[m from https://testssl.sh/\n"
        "  Using OpenSSL 3.6.5 (Sep 29 2026)\n"
        "  Using bash 5.3.15\n"
    )
    assert parse_tool_version(testssl_out).version == "3.2.4"


def test_npm_audit_and_composer_audit_map_to_real_packages_and_subcommands(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    mgr = UpdateManager(db)
    tools = [
        _make_tool("npm-audit", binary="npm", binary_path="/usr/bin/npm", version="12.2.0"),
        _make_tool(
            "composer-audit", binary="composer", binary_path="/usr/bin/composer", version="2.11.1"
        ),
        _make_tool("testssl", binary="testssl", binary_path="/usr/bin/testssl", version="3.2.4"),
        _make_tool("owasp-zap", binary="zaproxy", binary_path="/usr/bin/zaproxy", version="2.17.0"),
    ]
    with (
        patch(
            "antxs.updates.manager.query_dpkg_owner",
            side_effect=lambda p: {
                "/usr/bin/npm": "npm",
                "/usr/bin/composer": "composer",
                "/usr/bin/testssl": "testssl.sh",
                "/usr/bin/zaproxy": "zaproxy",
            }.get(p),
        ),
        patch("antxs.updates.manager.query_dpkg_version", return_value=None),
    ):
        items = {i.component: i for i in mgr.check_updates(tools, offline=True)}

    npm = items["npm-audit"]
    assert npm.executable_name == "npm"
    assert npm.subcommand == "audit"
    assert npm.package_manager == "apt"
    assert npm.package_name == "npm"
    assert npm.recommended_command == "sudo apt update && sudo apt install --only-upgrade npm"
    assert "npm-audit" not in (npm.recommended_command or "")

    comp = items["composer-audit"]
    assert comp.executable_name == "composer"
    assert comp.subcommand == "audit"
    assert comp.package_manager == "apt"
    assert comp.package_name == "composer"
    assert comp.recommended_command == "sudo apt update && sudo apt install --only-upgrade composer"
    assert "composer-audit" not in (comp.recommended_command or "")

    assert items["testssl"].package_name == "testssl.sh"
    assert (
        items["testssl"].recommended_command
        == "sudo apt update && sudo apt install --only-upgrade testssl.sh"
    )
    assert items["owasp-zap"].executable_name == "zaproxy"
    assert items["owasp-zap"].package_name == "zaproxy"
    assert (
        items["owasp-zap"].recommended_command
        == "sudo apt update && sudo apt install --only-upgrade zaproxy"
    )


def test_never_generates_generic_apt_command_for_unmapped_or_non_apt_tools(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    mgr = UpdateManager(db)
    tools = [
        _make_tool(
            "mystery-scanner",
            binary="mystery-scanner",
            binary_path="/usr/bin/mystery-scanner",
            version="1.2.3",
        ),
        _make_tool(
            "nuclei", binary="nuclei", binary_path="/usr/local/bin/nuclei", version="3.11.1"
        ),
        _make_tool(
            "semgrep",
            binary="semgrep",
            binary_path=str(tmp_path / ".local" / "bin" / "semgrep"),
            version="1.90.0",
        ),
        _make_tool("gosec", binary="gosec", binary_path="/usr/local/bin/gosec", version="2.20.0"),
        _make_tool(
            "brakeman", binary="brakeman", binary_path="/usr/local/bin/brakeman", version="6.2.0"
        ),
    ]
    with (
        patch("antxs.updates.manager.query_dpkg_owner", return_value=None),
        patch("antxs.updates.manager.query_dpkg_version", return_value=None),
    ):
        items = {i.component: i for i in mgr.check_updates(tools, offline=True)}

    # Unmapped tool: no apt command fabricated!
    mystery = items["mystery-scanner"]
    assert mystery.package_manager == "unknown"
    assert mystery.package_name is None
    assert mystery.recommended_command is None
    assert mystery.status == "unmapped_package"

    # Custom binary in /usr/local/bin: must NOT suggest apt upgrade even though nuclei has an apt mapping
    local_nuclei = items["nuclei"]
    assert local_nuclei.package_manager == "custom_or_local"
    assert "apt " not in (local_nuclei.recommended_command or "")

    # Non-APT upstream tools must use their real package manager, never apt
    assert items["semgrep"].package_manager == "pipx"
    assert "apt " not in (items["semgrep"].recommended_command or "")
    assert items["gosec"].package_manager == "github_release"
    assert "apt " not in (items["gosec"].recommended_command or "")
    assert items["brakeman"].package_manager == "gem"
    assert "apt " not in (items["brakeman"].recommended_command or "")

    # Verify PACKAGE_MAPPINGS contains explicit metadata for non-APT tools
    assert PACKAGE_MAPPINGS["pip-audit"].package_manager == "pipx"


def test_distinguishes_missing_unavailable_placeholder_and_timeout(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    mgr = UpdateManager(db)
    tools = [
        _make_tool(
            "osv-scanner",
            status=ToolStatus.MISSING,
            version=None,
            version_status="missing",
            version_verified=False,
        ),
        _make_tool(
            "whatweb",
            binary_path="/usr/bin/whatweb",
            version=None,
            version_status="unavailable",
            version_verified=False,
        ),
        _make_tool(
            "trivy",
            binary_path="/usr/bin/trivy",
            version=None,
            version_status="placeholder",
            version_verified=False,
            raw_version_output="dev",
        ),
        _make_tool(
            "owasp-zap",
            binary="zaproxy",
            binary_path="/usr/bin/zaproxy",
            version=None,
            version_status="timeout",
            version_verified=False,
            status=ToolStatus.RESTRICTED,
            status_reason="Probe versi timeout (>8s).",
        ),
    ]
    with (
        patch(
            "antxs.updates.manager.query_dpkg_owner",
            side_effect=lambda p: {
                "/usr/bin/whatweb": "whatweb",
                "/usr/bin/trivy": "trivy",
                "/usr/bin/zaproxy": "zaproxy",
            }.get(p),
        ),
        patch(
            "antxs.updates.manager.query_dpkg_version",
            side_effect=lambda pkg: {"trivy": "0.76.0-0kali1"}.get(pkg),
        ),
    ):
        items = {i.component: i for i in mgr.check_updates(tools, offline=True)}

    assert items["osv-scanner"].status == "missing"
    assert items["osv-scanner"].version_status == "missing"

    assert items["whatweb"].status == "version_unavailable"
    assert items["whatweb"].version_status == "unavailable"
    assert items["whatweb"].current_version is None

    assert items["trivy"].status == "version_placeholder"
    assert items["trivy"].version_status == "placeholder"
    assert items["trivy"].current_version is None
    assert items["trivy"].version_verified is False
    assert items["trivy"].package_version == "0.76.0-0kali1"

    assert items["owasp-zap"].status == "version_timeout"
    assert items["owasp-zap"].version_status == "timeout"
    assert items["owasp-zap"].current_version is None


def test_adapter_detect_reports_timeout_explicitly() -> None:
    adapter = NmapAdapter()
    timeout_res = SubprocessResult(
        command=["/usr/bin/nmap", "--version"],
        returncode=-1,
        stdout="",
        stderr="",
        duration_seconds=8.0,
        timed_out=True,
    )
    with (
        patch.object(adapter, "find_binary", return_value="/usr/bin/nmap"),
        patch("antxs.adapters.base.run_safe_subprocess", return_value=timeout_res),
        patch("antxs.adapters.base.query_dpkg_owner", return_value="nmap"),
        patch("antxs.adapters.base.query_dpkg_version", return_value="7.993+dfsg-1kali1"),
    ):
        info = adapter.detect()
    assert info.status == ToolStatus.RESTRICTED
    assert info.version_status == "timeout"
    assert info.version is None
    assert info.version_verified is False
    assert info.package_version == "7.993+dfsg-1kali1"
    assert "timeout" in (info.status_reason or "").lower()


def test_never_claims_up_to_date_without_online_check(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    mgr = UpdateManager(db)
    tools = [_make_tool("whatweb", binary_path="/usr/bin/whatweb", version="0.6.4")]
    with (
        patch("antxs.updates.manager.query_dpkg_owner", return_value="whatweb"),
        patch("antxs.updates.manager.query_dpkg_version", return_value="0.6.4-1"),
    ):
        offline_items = mgr.check_updates(tools, offline=True)
        online_req_items = mgr.check_updates(tools, offline=False)

    for item in offline_items:
        assert item.status != "up_to_date", item
        assert item.latest_version is None, item
        assert item.latest_version_checked is False, item
        assert item.check_mode == "local_inventory", item

    for item in online_req_items:
        assert item.status != "up_to_date", item
        assert item.latest_version is None, item
        assert item.latest_version_checked is False, item
        assert item.check_mode == "online_check_not_performed", item


def test_cli_update_check_json_distinguishes_local_inventory(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))  # type: ignore[attr-defined]
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))  # type: ignore[attr-defined]
    runner = CliRunner()
    res = runner.invoke(app, ["update", "check", "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.output)
    assert payload["check_mode"] == "local_inventory"
    assert payload["online_check_performed"] is False
    items = {i["component"]: i for i in payload["items"]}
    assert items["antxs"]["status"] == "local_only_not_checked"
    assert items["owasp-intelligence-catalog"]["status"] == "local_only_not_checked"
    assert all(i["status"] != "up_to_date" for i in payload["items"])
