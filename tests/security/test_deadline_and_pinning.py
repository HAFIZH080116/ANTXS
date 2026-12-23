"""Regression tests for TLS DNS pinning, DNS bounded checks, global deadlines, and engine limits."""

from __future__ import annotations

import datetime
import json
import socket
import ssl
import stat
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import ScanCancelledError, ScopeError
from antxs.core.models import (
    Confidence,
    ResolvedTarget,
    ScanConfig,
    ScanProfile,
    ScanStatus,
    ScopeDefinition,
    Severity,
    TargetType,
    ToolExecutionResult,
)
from antxs.core.orchestrator import ScanOrchestrator
from antxs.database.manager import DatabaseManager
from antxs.engines.api_engine import MAX_SCHEMA_BYTES, run_api_schema_scan
from antxs.engines.code_engine import run_local_code_scan
from antxs.engines.dns_engine import _query_txt_dig, run_dns_hygiene
from antxs.engines.tls_engine import _resolve_pinned_tls_ip, run_tls_inspection
from antxs.findings.normalizer import create_finding
from antxs.reporting.generator import ReportGenerator
from antxs.security.scope import ScopeManager


def _cert_der(cn: str = "pinned.example.test") -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls_hostname_without_scope_manager_fails_closed() -> None:
    target = ResolvedTarget(
        raw_input="https://no-scope.example.test:443/",
        normalized="https://no-scope.example.test:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="no-scope.example.test",
        port=443,
    )
    with pytest.raises(ScopeError, match="scope_manager"):
        _resolve_pinned_tls_ip(
            "no-scope.example.test",
            443,
            scope_manager=None,
            allow_internal=False,
            timeout=5.0,
            cancel_event=None,
        )

    with patch("antxs.engines.tls_engine.socket.create_connection") as mock_conn:
        res = run_tls_inspection(target, timeout=5.0, scope_manager=None)
    assert res.success is False
    assert "scope_manager" in (res.error_message or "")
    assert mock_conn.call_count == 0


def test_tls_pins_dns_once_on_fallback_and_preserves_sni_and_blocks_rebinding() -> None:
    mgr = ScopeManager()
    target = ResolvedTarget(
        raw_input="https://rebind.example.test:443/",
        normalized="https://rebind.example.test:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="rebind.example.test",
        port=443,
    )
    good_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    rebind_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
    cert_der = _cert_der("rebind.example.test")

    raw_sock1 = MagicMock()
    raw_sock1.__enter__.return_value = raw_sock1
    raw_sock2 = MagicMock()
    raw_sock2.__enter__.return_value = raw_sock2
    tls_sock = MagicMock()
    tls_sock.__enter__.return_value = tls_sock
    tls_sock.version.return_value = "TLSv1.3"
    tls_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    tls_sock.getpeercert.return_value = cert_der

    verified_ctx = MagicMock()
    verified_ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("self-signed")
    fallback_ctx = MagicMock()
    fallback_ctx.wrap_socket.return_value = tls_sock

    with (
        patch(
            "antxs.engines.tls_engine.resolve_host_bounded",
            side_effect=[good_dns, rebind_dns],
        ) as mock_resolve,
        patch(
            "antxs.engines.tls_engine.ssl.create_default_context",
            side_effect=[verified_ctx, fallback_ctx],
        ),
        patch(
            "antxs.engines.tls_engine.socket.create_connection",
            side_effect=[raw_sock1, raw_sock2],
        ) as mock_conn,
    ):
        res = run_tls_inspection(target, timeout=5.0, scope_manager=mgr, allow_internal=False)

    assert res.success is True
    # DNS resolved only once even though fallback unverified handshake ran!
    assert mock_resolve.call_count == 1
    assert mock_conn.call_count == 2
    assert mock_conn.call_args_list[0].args[0] == ("93.184.216.34", 443)
    assert mock_conn.call_args_list[1].args[0] == ("93.184.216.34", 443)
    assert verified_ctx.wrap_socket.call_args.kwargs["server_hostname"] == "rebind.example.test"
    assert fallback_ctx.wrap_socket.call_args.kwargs["server_hostname"] == "rebind.example.test"


def test_tls_metadata_mapped_ipv6_and_pre_connect_cancellation() -> None:
    mgr = ScopeManager()
    for bad_host in ("169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254"):
        t = ResolvedTarget(
            raw_input=f"https://[{bad_host}]:443/" if ":" in bad_host else f"https://{bad_host}/",
            normalized=f"https://[{bad_host}]:443/" if ":" in bad_host else f"https://{bad_host}/",
            target_type=TargetType.URL,
            scheme="https",
            host=bad_host,
            port=443,
            is_internal=True,
        )
        with patch("antxs.engines.tls_engine.socket.create_connection") as mock_conn:
            res = run_tls_inspection(t, timeout=5.0, scope_manager=mgr, allow_internal=True)
        assert res.success is False
        assert mock_conn.call_count == 0

    # Cancel event tripped during DNS resolution stops TCP connection
    cancel_evt = threading.Event()

    def _cancel_dns(*_args: object, **_kwargs: object) -> list[Any]:
        cancel_evt.set()
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    dom_target = ResolvedTarget(
        raw_input="https://cancel.example.test:443/",
        normalized="https://cancel.example.test:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="cancel.example.test",
        port=443,
    )
    with (
        patch("antxs.engines.tls_engine.resolve_host_bounded", side_effect=_cancel_dns),
        patch("antxs.engines.tls_engine.socket.create_connection") as mock_conn,
        pytest.raises(ScanCancelledError),
    ):
        run_tls_inspection(dom_target, timeout=5.0, scope_manager=mgr, cancel_event=cancel_evt)
    assert mock_conn.call_count == 0


def test_dns_bounded_timeout_and_dig_cancellation_and_deadline_preserves_findings() -> None:
    target = ScopeManager().validate_target("example.com")

    # 1. Bounded resolver timeout fails closed without invoking dig
    with (
        patch(
            "antxs.engines.dns_engine.resolve_host_bounded",
            side_effect=ScopeError("Timeout resolusi DNS (0.2s) untuk example.com (fail-closed)."),
        ),
        patch("antxs.engines.dns_engine._query_txt_dig") as mock_dig,
    ):
        res_to = run_dns_hygiene(target, offline=False, timeout=0.5)
    assert res_to.success is False
    assert "timeout" in (res_to.error_message or "").lower()
    assert mock_dig.call_count == 0

    # 2. Cancellation during dig propagates ScanCancelledError (not swallowed!)
    cancel_evt = threading.Event()
    with (
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch(
            "antxs.engines.dns_engine.run_safe_subprocess",
            side_effect=ScanCancelledError("cancelled during dig"),
        ) as mock_sub,
        pytest.raises(ScanCancelledError),
    ):
        _query_txt_dig("example.com", "TXT", timeout=2.0, cancel_event=cancel_evt)
    assert mock_sub.call_args.kwargs["cancel_event"] is cancel_evt

    # 3. Deadline reached mid-way stops subsequent dig queries and keeps DNS summary finding
    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    now_dns = {"t": 0.0}

    def _resolve_then_expire(*_args: object, **_kwargs: object) -> list[Any]:
        now_dns["t"] = 100.0
        return fake_addr

    with (
        patch("antxs.engines.dns_engine.time.monotonic", side_effect=lambda: now_dns["t"]),
        patch("antxs.engines.dns_engine.resolve_host_bounded", side_effect=_resolve_then_expire),
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch("antxs.engines.dns_engine._query_txt_dig") as mock_dig,
    ):
        res_dl = run_dns_hygiene(target, offline=False, timeout=10.0, deadline=50.0)
    assert res_dl.success is True
    assert mock_dig.call_count == 0
    assert any(f.title == "DNS Address Resolution Summary" for f in res_dl.findings)
    assert any("batas waktu" in w.lower() for w in res_dl.warnings)


def test_orchestrator_global_deadline_dns_tls_http_adapter_and_partial_status(
    tmp_path: Path,
) -> None:
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])

    # A. Deadline hit after DNS stops TLS/HTTP, preserves DNS finding, marks PARTIAL
    dns_finding = create_finding(
        title="DNS Address Resolution Summary",
        affected_asset="127.0.0.1",
        location="127.0.0.1",
        discovery_tool="antxs-dns",
        severity=Severity.INFORMATIONAL,
        confidence=Confidence.HIGH,
        evidence="127.0.0.1",
        description="demo",
        impact="info",
        remediation="none",
    )
    clock_state = {"t": 0.0}

    def _fake_clock() -> float:
        return clock_state["t"]

    def _slow_dns(*_args: object, **_kwargs: object) -> ToolExecutionResult:
        clock_state["t"] = 10.0  # exhausts timeout_seconds=5
        return ToolExecutionResult(
            tool_name="antxs-dns",
            tool_version="builtin-1.0",
            success=True,
            findings=[dns_finding],
        )

    cfg = ScanConfig(
        target="http://127.0.0.1:8080/",
        profile=ScanProfile.QUICK,
        allow_internal=True,
        timeout_seconds=5,
        generate_reports=False,
        enabled_tools=["antxs-dns", "antxs-tls", "antxs-web-passive"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", side_effect=_fake_clock),
        patch("antxs.core.orchestrator.run_dns_hygiene", side_effect=_slow_dns) as mock_dns,
        patch("antxs.core.orchestrator.run_tls_inspection") as mock_tls,
        patch("antxs.core.orchestrator.fetch_http_snapshot") as mock_http,
    ):
        rec = orch.run_scan(cfg)

    assert mock_dns.call_count == 1
    assert mock_dns.call_args.kwargs["deadline"] == 5.0
    assert mock_tls.call_count == 0
    assert mock_http.call_count == 0
    assert rec.status == ScanStatus.PARTIAL
    assert len(rec.findings) == 1
    assert rec.findings[0].title == "DNS Address Resolution Summary"
    assert any("batas waktu total" in lim.lower() for lim in rec.limitations)

    # B. External adapter does NOT get a 5s floor when remaining time < 5s (e.g. 1.2s)
    fake_adapter = MagicMock()
    fake_adapter.metadata.name = "fake-adapter"
    fake_adapter.metadata.display_name = "Fake Adapter"
    fake_adapter.execute.return_value = ToolExecutionResult(
        tool_name="fake-adapter", tool_version="1.0", success=True
    )
    clock_state["t"] = 3.8  # remaining = 5.0 - 3.8 = 1.2s

    def _select(*_args: object, **_kwargs: object) -> tuple[list[Any], list[dict[str, str]]]:
        return [fake_adapter], []

    clock_ticks = {"n": 0}

    def _adapter_clock() -> float:
        clock_ticks["n"] += 1
        # start_mono = 0.0, then 3.8s elapsed -> remaining = 1.2s
        return 0.0 if clock_ticks["n"] == 1 else 3.8

    cfg_ad = ScanConfig(
        target=str(tmp_path),
        profile=ScanProfile.QUICK,
        offline=True,
        timeout_seconds=5,
        per_tool_timeout=60,
        generate_reports=False,
        enabled_tools=["fake-adapter"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", side_effect=_adapter_clock),
        patch.object(orch.adapter_manager, "select_adapters", side_effect=_select),
    ):
        rec_ad = orch.run_scan(cfg_ad)

    assert fake_adapter.execute.call_count == 1
    passed_to = fake_adapter.execute.call_args.kwargs["timeout"]
    assert passed_to == pytest.approx(1.2, abs=1e-6)
    assert passed_to < 5.0
    assert rec_ad.status == ScanStatus.COMPLETED


def test_orchestrator_passes_bounded_timeout_to_dns_tls_http(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])
    cfg = ScanConfig(
        target="https://127.0.0.1:8443/",
        profile=ScanProfile.QUICK,
        allow_internal=True,
        timeout_seconds=5,
        per_tool_timeout=60,
        generate_reports=False,
        enabled_tools=["antxs-dns", "antxs-tls", "antxs-web-passive"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", return_value=10.0),
        patch(
            "antxs.core.orchestrator.run_dns_hygiene",
            return_value=ToolExecutionResult(
                tool_name="antxs-dns", tool_version="1.0", success=True, skipped=True
            ),
        ) as mock_dns,
        patch(
            "antxs.core.orchestrator.run_tls_inspection",
            return_value=ToolExecutionResult(
                tool_name="antxs-tls", tool_version="1.0", success=True
            ),
        ) as mock_tls,
        patch(
            "antxs.core.orchestrator.fetch_http_snapshot",
            return_value=(None, [], "stopped"),
        ) as mock_http,
    ):
        orch.run_scan(cfg)

    assert mock_dns.call_args.kwargs["timeout"] == pytest.approx(5.0)
    assert mock_dns.call_args.kwargs["deadline"] == pytest.approx(15.0)
    assert mock_tls.call_args.kwargs["timeout"] == pytest.approx(5.0)
    assert mock_tls.call_args.kwargs["deadline"] == pytest.approx(15.0)
    assert mock_http.call_args.kwargs["timeout"] == pytest.approx(5.0)


def test_local_code_engine_stops_at_deadline_and_keeps_findings(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a_vuln.py").write_text("eval('1')\n", encoding="utf-8")
    (proj / "b_vuln.py").write_text("exec('2')\n", encoding="utf-8")
    target = ScopeManager().validate_target(str(proj))

    # Allow traversal & first file scan, then trigger deadline before second file
    now_val = {"t": 0.0}

    def _clock() -> float:
        return now_val["t"]

    real_create = __import__(
        "antxs.engines.code_engine", fromlist=["create_finding"]
    ).create_finding

    def _create_then_expire(*args: Any, **kwargs: Any) -> Any:
        res = real_create(*args, **kwargs)
        now_val["t"] = 999.0
        return res

    with (
        patch("antxs.engines.code_engine.time.monotonic", side_effect=_clock),
        patch("antxs.engines.code_engine.create_finding", side_effect=_create_then_expire),
    ):
        res = run_local_code_scan(target, deadline=10.0)

    assert res.success is True
    assert res.metadata["truncated_by_deadline"] is True
    assert res.metadata["scanned_files"] == 1
    assert len(res.findings) == 1
    assert any("batas waktu" in w.lower() for w in res.warnings)


def test_api_schema_stops_at_deadline_and_rejects_oversized_file(tmp_path: Path) -> None:
    # 1. Oversized file rejected BEFORE read_text is invoked
    big_file = tmp_path / "openapi.json"
    big_file.write_text('{"openapi":"3.0.0"}', encoding="utf-8")
    target_big = ResolvedTarget(
        raw_input=str(big_file),
        normalized=str(big_file),
        target_type=TargetType.API_SCHEMA,
        is_internal=True,
    )
    fake_stat = MagicMock()
    fake_stat.st_mode = stat.S_IFREG | 0o644
    fake_stat.st_size = MAX_SCHEMA_BYTES + 1
    with (
        patch.object(Path, "stat", return_value=fake_stat),
        patch.object(Path, "read_text") as mock_read,
    ):
        res_big = run_api_schema_scan(target_big)
    assert res_big.success is False
    assert "melebihi batas" in (res_big.error_message or "").lower()
    assert mock_read.call_count == 0

    # 2. Deadline reached during route iteration preserves findings gathered so far
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Demo", "version": "1.0"},
        "paths": {
            "/admin/a": {"delete": {"responses": {"200": {"description": "ok"}}}},
            "/admin/b": {"delete": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    schema_file = tmp_path / "small_openapi.json"
    schema_file.write_text(json.dumps(spec), encoding="utf-8")
    target_small = ScopeManager().validate_target(str(schema_file))
    now_val = {"t": 0.0}
    real_create = __import__("antxs.engines.api_engine", fromlist=["create_finding"]).create_finding

    def _expire_after_first_route(*args: Any, **kwargs: Any) -> Any:
        res = real_create(*args, **kwargs)
        if "admin/a" in str(kwargs.get("location", "")):
            now_val["t"] = 999.0
        return res

    with (
        patch("antxs.engines.api_engine.time.monotonic", side_effect=lambda: now_val["t"]),
        patch("antxs.engines.api_engine.create_finding", side_effect=_expire_after_first_route),
    ):
        res_dl = run_api_schema_scan(target_small, deadline=10.0)

    assert res_dl.success is True
    assert res_dl.metadata["truncated_by_deadline"] is True
    assert len(res_dl.findings) >= 1
    assert any("admin/a" in f.location for f in res_dl.findings)
    assert not any("admin/b" in f.location for f in res_dl.findings)
    assert any("batas waktu" in w.lower() for w in res_dl.warnings)


def test_user_cancellation_stays_cancelled_and_keeps_findings(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])
    cancel_evt = threading.Event()

    def _code_then_cancel(*_args: object, **_kwargs: object) -> ToolExecutionResult:
        cancel_evt.set()
        return ToolExecutionResult(
            tool_name="antxs-code-engine",
            tool_version="builtin-1.0",
            success=True,
            findings=[
                create_finding(
                    title="Finding Before Cancel",
                    affected_asset=proj.name,
                    location="x.py:1",
                    discovery_tool="antxs-code-engine",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    evidence="e",
                    description="d",
                    impact="i",
                    remediation="r",
                )
            ],
        )

    cfg = ScanConfig(
        target=str(proj),
        profile=ScanProfile.QUICK,
        offline=True,
        generate_reports=False,
        enabled_tools=["antxs-code-engine", "antxs-xss-engine"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with patch("antxs.core.orchestrator.run_local_code_scan", side_effect=_code_then_cancel):
        rec = orch.run_scan(cfg, cancel_event=cancel_evt)

    assert rec.status == ScanStatus.CANCELLED
    assert rec.status != ScanStatus.PARTIAL
    assert len(rec.findings) == 1
    assert rec.findings[0].title == "Finding Before Cancel"
