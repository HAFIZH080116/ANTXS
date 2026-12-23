"""Regression tests for initial scope DNS deadlines/cancellation and tri-state DNS dig results."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import ScanCancelledError, ScopeError
from antxs.core.models import (
    Confidence,
    ScanConfig,
    ScanProfile,
    ScanStatus,
    ScopeDefinition,
    Severity,
    ToolExecutionResult,
)
from antxs.core.orchestrator import ScanOrchestrator
from antxs.core.subprocess_runner import SubprocessResult
from antxs.database.manager import DatabaseManager
from antxs.engines.dns_engine import _query_txt_dig, run_dns_hygiene
from antxs.findings.normalizer import create_finding
from antxs.reporting.generator import ReportGenerator
from antxs.security.scope import ScopeManager


def _addr(ip: str, port: int = 443) -> list[tuple[Any, Any, Any, Any, tuple[Any, ...]]]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr: tuple[Any, ...] = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


# --- A. Scope DNS ---


def test_validate_target_uses_bounded_resolver_and_respects_deadline_and_cancel() -> None:
    mgr = ScopeManager()
    with patch(
        "antxs.security.scope.resolve_host_bounded", return_value=_addr("93.184.216.34")
    ) as mock_res:
        resolved = mgr.validate_target(
            "https://scoped.example.test/",
            resolve_dns=True,
            deadline=time.monotonic() + 2.0,
        )
    assert mock_res.call_count == 1
    assert 0.0 < mock_res.call_args.kwargs["timeout"] <= 2.0
    assert resolved.resolved_ips == ["93.184.216.34"]

    # Expired deadline fails closed immediately without invoking resolver
    with (
        patch("antxs.security.scope.resolve_host_bounded") as mock_res,
        pytest.raises(ScopeError, match="Batas waktu"),
    ):
        mgr.validate_target(
            "https://expired.example.test/",
            resolve_dns=True,
            deadline=time.monotonic() - 1.0,
        )
    assert mock_res.call_count == 0

    # DNS timeout fails closed promptly without blocking
    release_evt = threading.Event()

    def _slow_getaddrinfo(*_args: object, **_kwargs: object) -> list[Any]:
        release_evt.wait(timeout=5.0)
        return _addr("93.184.216.34")

    try:
        start = time.monotonic()
        with (
            patch(
                "antxs.security.dns_resolver.socket.getaddrinfo",
                side_effect=_slow_getaddrinfo,
            ),
            pytest.raises(ScopeError, match="Timeout"),
        ):
            mgr.validate_target(
                "slow-scope.example.test",
                resolve_dns=True,
                deadline=time.monotonic() + 0.15,
            )
        assert time.monotonic() - start < 1.5
    finally:
        release_evt.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                with patch(
                    "antxs.security.dns_resolver.socket.getaddrinfo",
                    return_value=_addr("93.184.216.34"),
                ):
                    mgr.validate_target("ok.example.test", resolve_dns=True)
                break
            except ScopeError:
                time.sleep(0.05)

    # Pre-set and mid-resolution cancel_event propagate ScanCancelledError
    pre_cancel = threading.Event()
    pre_cancel.set()
    with pytest.raises(ScanCancelledError):
        mgr.validate_target("cancel.example.test", resolve_dns=True, cancel_event=pre_cancel)

    mid_cancel = threading.Event()

    def _cancel_after_lookup(*_args: object, **_kwargs: object) -> list[Any]:
        mid_cancel.set()
        return _addr("93.184.216.34")

    with (
        patch("antxs.security.scope.resolve_host_bounded", side_effect=_cancel_after_lookup),
        pytest.raises(ScanCancelledError),
    ):
        mgr.validate_target("cancel-mid.example.test", resolve_dns=True, cancel_event=mid_cancel)


def test_validate_target_dns_enforces_metadata_internal_and_allowlists() -> None:
    mgr = ScopeManager()
    for bad_ip in ("169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254"):
        with (
            patch("antxs.security.scope.resolve_host_bounded", return_value=_addr(bad_ip)),
            pytest.raises(ScopeError, match="metadata"),
        ):
            mgr.validate_target("meta-alias.example.test", allow_internal=True, resolve_dns=True)

    with (
        patch("antxs.security.scope.resolve_host_bounded", return_value=_addr("10.0.0.5")),
        pytest.raises(ScopeError, match="internal"),
    ):
        mgr.validate_target("priv.example.test", allow_internal=False, resolve_dns=True)

    with patch("antxs.security.scope.resolve_host_bounded", return_value=_addr("10.0.0.5")):
        res_int = mgr.validate_target("priv.example.test", allow_internal=True, resolve_dns=True)
    assert res_int.is_internal is True
    assert res_int.resolved_ips == ["10.0.0.5"]

    scoped = ScopeManager(
        ScopeDefinition(
            allowed_domains=["allowed.example.test"],
            excluded_hosts=["blocked.allowed.example.test"],
        )
    )
    with patch("antxs.security.scope.resolve_host_bounded", return_value=_addr("93.184.216.34")):
        assert scoped.validate_target("app.allowed.example.test", resolve_dns=True).in_scope
        with pytest.raises(ScopeError):
            scoped.validate_target("blocked.allowed.example.test", resolve_dns=True)
        with pytest.raises(ScopeError):
            scoped.validate_target("evil.example.test", resolve_dns=True)


# --- B. DNS query tri-state accuracy ---


def test_query_txt_dig_tristate_semantics() -> None:
    with patch("antxs.engines.dns_engine.shutil.which", return_value=None):
        assert _query_txt_dig("example.com", "TXT") is None

    with (
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            return_value=SubprocessResult(["dig"], 0, "", "", 0.01),
        ),
    ):
        assert _query_txt_dig("example.com", "TXT") == []

    with (
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            return_value=SubprocessResult(["dig"], 0, '"v=spf1 -all"\n', "", 0.01),
        ),
    ):
        assert _query_txt_dig("example.com", "TXT") == ["v=spf1 -all"]

    with (
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            return_value=SubprocessResult(["dig"], 2, "", "SERVFAIL", 0.01),
        ),
    ):
        assert _query_txt_dig("example.com", "TXT") is None

    with (
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            return_value=SubprocessResult(["dig"], -1, "", "", 1.0, timed_out=True),
        ),
    ):
        assert _query_txt_dig("example.com", "TXT") is None

    with (
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            side_effect=ScanCancelledError("cancelled"),
        ),
        pytest.raises(ScanCancelledError),
    ):
        _query_txt_dig("example.com", "TXT", cancel_event=threading.Event())


def test_dns_hygiene_empty_vs_present_vs_error_and_timeout() -> None:
    target = ScopeManager().validate_target("example.com")
    fake_addr = _addr("93.184.216.34", 0)

    # Empty successful results -> Missing SPF, DMARC, CAA findings ARE emitted
    with (
        patch("antxs.engines.dns_engine.resolve_host_bounded", return_value=fake_addr),
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch("antxs.engines.dns_engine._query_txt_dig", return_value=[]),
    ):
        res_empty = run_dns_hygiene(target, offline=False)
    titles_empty = " | ".join(f.title for f in res_empty.findings)
    assert "Missing SPF" in titles_empty
    assert "Missing DMARC" in titles_empty
    assert "Missing CAA" in titles_empty

    # Non-empty valid results -> NO Missing findings
    def _present(name: str, rtype: str = "TXT", *_a: object, **_kw: object) -> list[str]:
        if rtype == "TXT":
            return ["v=DMARC1; p=reject"] if name.startswith("_dmarc") else ["v=spf1 -all"]
        if rtype == "CAA":
            return ['0 issue "letsencrypt.org"']
        return []

    with (
        patch("antxs.engines.dns_engine.resolve_host_bounded", return_value=fake_addr),
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch("antxs.engines.dns_engine._query_txt_dig", side_effect=_present),
    ):
        res_ok = run_dns_hygiene(target, offline=False)
    assert not any("Missing " in f.title for f in res_ok.findings)

    # Subprocess timeout (None) -> NO Missing findings, clear warning emitted
    with (
        patch("antxs.engines.dns_engine.resolve_host_bounded", return_value=fake_addr),
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            return_value=SubprocessResult(["dig"], -1, "", "", 1.0, timed_out=True),
        ),
    ):
        res_to = run_dns_hygiene(target, offline=False)
    assert not any("Missing " in f.title for f in res_to.findings)
    assert any("gagal atau timeout" in w.lower() for w in res_to.warnings)

    # Subprocess non-zero (None) -> NO Missing findings, clear warning emitted
    with (
        patch("antxs.engines.dns_engine.resolve_host_bounded", return_value=fake_addr),
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            return_value=SubprocessResult(["dig"], 2, "", "error", 0.1),
        ),
    ):
        res_err = run_dns_hygiene(target, offline=False)
    assert not any("Missing " in f.title for f in res_err.findings)
    assert any("gagal atau timeout" in w.lower() for w in res_err.warnings)


# --- C. Orchestrator initial validation deadline & cancellation ---


def test_orchestrator_enforces_deadline_and_cancel_during_initial_validation(
    tmp_path: Path,
) -> None:
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])

    cfg = ScanConfig(
        target="example.com",
        profile=ScanProfile.QUICK,
        offline=False,
        timeout_seconds=5,
        generate_reports=False,
        enabled_tools=["antxs-dns"],
    )

    # 1. User cancellation during initial validate_target -> CANCELLED (NOT PARTIAL)
    cancel_evt = threading.Event()
    with (
        patch(
            "antxs.core.orchestrator.ScopeManager.validate_target",
            side_effect=ScanCancelledError("cancelled at target validation"),
        ) as mock_val,
        patch("antxs.core.orchestrator.run_dns_hygiene") as mock_dns,
    ):
        rec_cancel = orch.run_scan(cfg, cancel_event=cancel_evt)
    assert mock_val.call_args.kwargs["cancel_event"] is cancel_evt
    assert mock_val.call_args.kwargs["deadline"] is not None
    assert mock_dns.call_count == 0
    assert rec_cancel.status == ScanStatus.CANCELLED
    assert rec_cancel.status != ScanStatus.PARTIAL

    # 2. Deadline expiry during initial validate_target -> PARTIAL (NOT CANCELLED)
    clock_val = {"t": 0.0}

    def _expire_during_validate(*_args: object, **_kwargs: object) -> Any:
        clock_val["t"] = 20.0
        raise ScopeError("Timeout resolusi DNS (5.0s) untuk example.com (fail-closed).")

    with (
        patch("antxs.core.orchestrator.time.monotonic", side_effect=lambda: clock_val["t"]),
        patch(
            "antxs.core.orchestrator.ScopeManager.validate_target",
            side_effect=_expire_during_validate,
        ),
        patch("antxs.core.orchestrator.run_dns_hygiene") as mock_dns,
    ):
        rec_dl = orch.run_scan(cfg)
    assert mock_dns.call_count == 0
    assert rec_dl.status == ScanStatus.PARTIAL
    assert rec_dl.status != ScanStatus.CANCELLED
    assert any("batas waktu total" in lim.lower() for lim in rec_dl.limitations)

    # 3. Prior findings preserved when deadline expires after first engine
    proj = tmp_path / "proj"
    proj.mkdir()
    kept_finding = create_finding(
        title="Kept Prior Finding",
        affected_asset=proj.name,
        location="a.py:1",
        discovery_tool="antxs-code-engine",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence="e",
        description="d",
        impact="i",
        remediation="r",
    )
    clock_val["t"] = 0.0

    def _code_then_expire(*_args: object, **_kwargs: object) -> ToolExecutionResult:
        clock_val["t"] = 20.0
        return ToolExecutionResult(
            tool_name="antxs-code-engine",
            tool_version="builtin-1.0",
            success=True,
            findings=[kept_finding],
        )

    cfg_local = ScanConfig(
        target=str(proj),
        profile=ScanProfile.QUICK,
        offline=True,
        timeout_seconds=5,
        generate_reports=False,
        enabled_tools=["antxs-code-engine", "antxs-xss-engine"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", side_effect=lambda: clock_val["t"]),
        patch("antxs.core.orchestrator.run_local_code_scan", side_effect=_code_then_expire),
    ):
        rec_kept = orch.run_scan(cfg_local)
    assert rec_kept.status == ScanStatus.PARTIAL
    assert len(rec_kept.findings) == 1
    assert rec_kept.findings[0].title == "Kept Prior Finding"
