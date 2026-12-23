"""Regression tests for publication-readiness audit fixes (TLS pinning, cancelled IDs, deadline)."""

from __future__ import annotations

import datetime
import socket
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import ScanCancelledError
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
from antxs.engines.tls_engine import run_tls_inspection
from antxs.findings.normalizer import create_finding
from antxs.reporting.generator import ReportGenerator
from antxs.security.scope import ScopeManager


def _make_dummy_cert_der() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pinned-tls.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=60))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls_engine_blocks_metadata_and_dns_rebinding_and_pins_ip() -> None:
    mgr = ScopeManager()
    # Even without scope_manager, literal cloud metadata IP must fail closed
    meta_target = ResolvedTarget(
        raw_input="https://169.254.169.254:443/",
        normalized="https://169.254.169.254:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="169.254.169.254",
        port=443,
        is_internal=True,
    )
    with patch("antxs.engines.tls_engine.socket.create_connection") as mock_conn:
        res_meta = run_tls_inspection(meta_target, timeout=5.0)
        assert res_meta.success is False
        assert "metadata" in (res_meta.error_message or "").lower()
        assert mock_conn.call_count == 0

    # Mapped IPv4-in-IPv6 metadata rejected even with allow_internal=True
    mapped_target = ResolvedTarget(
        raw_input="https://[::ffff:169.254.169.254]:443/",
        normalized="https://[::ffff:169.254.169.254]:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="::ffff:169.254.169.254",
        port=443,
        is_internal=True,
    )
    with patch("antxs.engines.tls_engine.socket.create_connection") as mock_conn:
        res_mapped = run_tls_inspection(
            mapped_target, timeout=5.0, scope_manager=mgr, allow_internal=True
        )
        assert res_mapped.success is False
        assert mock_conn.call_count == 0

    # Mixed public + metadata DNS record rejected before dialing
    domain_target = ResolvedTarget(
        raw_input="https://pinned-tls.test:443/",
        normalized="https://pinned-tls.test:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="pinned-tls.test",
        port=443,
    )
    mixed_dns = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
    ]
    with (
        patch("antxs.engines.tls_engine.resolve_host_bounded", return_value=mixed_dns),
        patch("antxs.engines.tls_engine.socket.create_connection") as mock_conn,
    ):
        res_mixed = run_tls_inspection(
            domain_target, timeout=5.0, scope_manager=mgr, allow_internal=False
        )
        assert res_mixed.success is False
        assert mock_conn.call_count == 0

    # Valid DNS pinned once; verified handshake + server_hostname keep original domain
    cert_der = _make_dummy_cert_der()
    raw_sock = MagicMock()
    raw_sock.__enter__.return_value = raw_sock
    tls_sock = MagicMock()
    tls_sock.__enter__.return_value = tls_sock
    tls_sock.version.return_value = "TLSv1.3"
    tls_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    tls_sock.getpeercert.return_value = cert_der
    ssl_ctx = MagicMock()
    ssl_ctx.wrap_socket.return_value = tls_sock
    good_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    with (
        patch(
            "antxs.engines.tls_engine.resolve_host_bounded", return_value=good_dns
        ) as mock_resolve,
        patch("antxs.engines.tls_engine.ssl.create_default_context", return_value=ssl_ctx),
        patch(
            "antxs.engines.tls_engine.socket.create_connection", return_value=raw_sock
        ) as mock_conn,
    ):
        res_ok = run_tls_inspection(
            domain_target, timeout=5.0, scope_manager=mgr, allow_internal=False
        )
    assert res_ok.success is True
    assert mock_resolve.call_count == 1
    assert mock_conn.call_args.args[0] == ("93.184.216.34", 443)
    assert ssl_ctx.wrap_socket.call_args.kwargs["server_hostname"] == "pinned-tls.test"


def test_cancelled_scan_preserves_prior_scan_findings_in_sqlite(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])

    def _shared_finding() -> ToolExecutionResult:
        return ToolExecutionResult(
            tool_name="antxs-code-engine",
            tool_version="builtin-1.1",
            success=True,
            findings=[
                create_finding(
                    title="Shared Static Finding",
                    affected_asset=proj.name,
                    location="app.py:1",
                    discovery_tool="antxs-code-engine",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    evidence="demo",
                    description="demo desc",
                    impact="demo impact",
                    remediation="demo fix",
                    cwe_ids=["CWE-79"],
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

    with patch("antxs.core.orchestrator.run_local_code_scan", return_value=_shared_finding()):
        scan1 = orch.run_scan(cfg)
    assert scan1.status == ScanStatus.COMPLETED
    assert len(scan1.findings) == 1

    cancel_evt = threading.Event()

    def _code_then_cancel(*_args: object, **_kwargs: object) -> ToolExecutionResult:
        cancel_evt.set()
        return _shared_finding()

    with patch("antxs.core.orchestrator.run_local_code_scan", side_effect=_code_then_cancel):
        scan2 = orch.run_scan(cfg, cancel_event=cancel_evt)

    assert scan2.status == ScanStatus.CANCELLED
    assert len(scan2.findings) == 1
    assert scan2.findings[0].finding_id != scan1.findings[0].finding_id
    assert scan2.findings[0].fingerprint == scan1.findings[0].fingerprint

    loaded1 = db.get_scan(scan1.scan_id, include_findings=True)
    loaded2 = db.get_scan(scan2.scan_id, include_findings=True)
    assert loaded1 is not None and len(loaded1.findings) == 1
    assert loaded2 is not None and len(loaded2.findings) == 1


def test_orchestrator_deadline_stops_builtin_engines(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])
    cfg = ScanConfig(
        target=str(proj),
        profile=ScanProfile.QUICK,
        offline=True,
        generate_reports=False,
        timeout_seconds=5,
        enabled_tools=["antxs-code-engine", "antxs-xss-engine"],
        scope=ScopeDefinition(allow_internal=True),
    )

    # Simulate wall-clock monotonic jump beyond timeout_seconds immediately
    ticks = {"n": 0}

    def _clock() -> float:
        ticks["n"] += 1
        return 0.0 if ticks["n"] == 1 else 10.0

    with (
        patch("antxs.core.orchestrator.time.monotonic", side_effect=_clock),
        patch("antxs.core.orchestrator.run_local_code_scan") as mock_code,
    ):
        scan = orch.run_scan(cfg)

    assert mock_code.call_count == 0
    assert scan.status == ScanStatus.PARTIAL
    assert any("batas waktu total" in lim.lower() for lim in scan.limitations)


def test_tls_engine_respects_cancel_event() -> None:
    mgr = ScopeManager()
    cancel_evt = threading.Event()
    cancel_evt.set()
    target = ResolvedTarget(
        raw_input="https://example.test:443/",
        normalized="https://example.test:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="example.test",
        port=443,
    )
    with pytest.raises(ScanCancelledError):
        run_tls_inspection(target, scope_manager=mgr, cancel_event=cancel_evt)
