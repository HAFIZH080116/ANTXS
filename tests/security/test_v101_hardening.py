"""v1.0.1 security hardening and engine accuracy regression tests."""

from __future__ import annotations

import ast
import base64
import datetime
import json
import secrets
import socket
import ssl
import stat
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from antxs.core.engine import ANTXSEngine
from antxs.core.exceptions import DatabaseError, ScopeError, ToolExecutionError
from antxs.core.logging_setup import configure_logging
from antxs.core.models import ScanConfig, ScopeDefinition
from antxs.core.subprocess_runner import run_safe_subprocess
from antxs.dashboard.server import create_dashboard_app
from antxs.database.manager import DatabaseManager
from antxs.engines.api_engine import inspect_jwt_configuration
from antxs.engines.dns_engine import run_dns_hygiene
from antxs.engines.tls_engine import run_tls_inspection
from antxs.security.redaction import REDACTED, redact_text
from antxs.security.scope import ScopeManager


def test_scope_blocks_ipv4_mapped_ipv6_ssrf_and_metadata() -> None:
    mgr = ScopeManager()
    for target in (
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "http://[::ffff:169.254.169.254]/",
    ):
        with pytest.raises(ScopeError):
            mgr.validate_target(target)
    # Cloud metadata must remain blocked even with allow_internal=True
    with pytest.raises(ScopeError):
        mgr.validate_target("::ffff:169.254.169.254", allow_internal=True)
    with pytest.raises(ScopeError):
        mgr.validate_target("http://[::ffff:169.254.169.254]/", allow_internal=True)


def test_scope_url_allowlist_enforces_host_and_path_boundaries() -> None:
    mgr = ScopeManager(ScopeDefinition(allowed_urls=["https://example.com/api"]))
    assert mgr.validate_target("https://example.com/api/v1").host == "example.com"
    for bypass in (
        "https://example.com.evil.org/api",
        "https://example.com/api2",
        "https://example.com:8443/api",
        "http://example.com/api",
    ):
        with pytest.raises(ScopeError):
            mgr.validate_target(bypass)


def test_scope_rejects_non_ascii_and_redirect_dns_rebinding_to_metadata() -> None:
    mgr = ScopeManager()
    with pytest.raises(ScopeError):
        mgr.validate_target("exаmple.com")  # Cyrillic 'а' homograph

    origin = mgr.validate_target("https://example.com/")
    assert mgr.is_redirect_in_scope(origin, "https://example.com/\r\nX-Injected: 1")[0] is False
    assert mgr.is_redirect_in_scope(origin, "https://user:pass@example.com/")[0] is False
    assert mgr.is_redirect_in_scope(origin, "http://localhost/admin")[0] is False

    fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
    with patch("antxs.security.dns_resolver.socket.getaddrinfo", return_value=fake_addrinfo):
        ok, reason = mgr.is_redirect_in_scope(origin, "https://example.com/next", resolve_dns=True)
        assert ok is False
        assert "metadata" in reason.lower()


def test_redaction_covers_multi_cookie_google_key_and_truncated_pem() -> None:
    sample = (
        "Cookie: session=firstsecret; csrftoken=secondsecret; prefs=thirdsecret\n"
        "key=AIzaSyDummyTestKey12345678901234567890123\n"
        "-----BEGIN RSA PRIVATE KEY----- truncated-inline-secret\n"
    )
    out = redact_text(sample)
    assert "firstsecret" not in out
    assert "secondsecret" not in out
    assert "thirdsecret" not in out
    assert "AIzaSyDummyTestKey" not in out
    assert "truncated-inline-secret" not in out
    assert REDACTED in out


def test_subprocess_bounded_output_and_invalid_inputs(tmp_path: Path) -> None:
    with pytest.raises(ToolExecutionError):
        run_safe_subprocess(["echo", "hi"], timeout=0)
    with pytest.raises(ToolExecutionError):
        run_safe_subprocess(["echo", "hi"], cwd=tmp_path / "missing-dir")

    res = run_safe_subprocess(
        ["python3", "-c", "print('A' * 50000)"],
        timeout=5.0,
        max_output_bytes=1024,
    )
    assert res.truncated is True
    assert len(res.stdout) == 1024


def test_database_integrity_backup_sidecar_perms_and_corruption(tmp_path: Path) -> None:
    db_path = tmp_path / "antxs.db"
    db = DatabaseManager(db_path)
    ok, msg = db.check_integrity()
    assert ok is True and msg.lower() == "ok"
    assert (stat.S_IMODE(db_path.stat().st_mode) & 0o077) == 0
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            assert (stat.S_IMODE(sidecar.stat().st_mode) & 0o077) == 0

    backup = db.backup_to(tmp_path / "backup" / "antxs-bak.db")
    assert backup.is_file()
    assert (stat.S_IMODE(backup.stat().st_mode) & 0o077) == 0

    corrupt_path = tmp_path / "corrupt.db"
    corrupt_path.write_bytes(b"NOT A SQLITE DATABASE")
    with pytest.raises(DatabaseError):
        DatabaseManager(corrupt_path)


def test_rotating_logger_enforces_private_permissions(tmp_path: Path) -> None:
    import logging

    logger = logging.getLogger("antxs")
    old_handlers = list(logger.handlers)
    logger.handlers.clear()
    try:
        configure_logging(tmp_path / "logs", level="INFO")
        logger.info("password=shouldneverappear123")
        log_file = tmp_path / "logs" / "antxs.log"
        assert log_file.is_file()
        assert (stat.S_IMODE(log_file.stat().st_mode) & 0o077) == 0
        content = log_file.read_text(encoding="utf-8")
        assert "shouldneverappear123" not in content
    finally:
        for h in list(logger.handlers):
            h.close()
        logger.handlers = old_handlers


def test_dashboard_rejects_empty_host_null_origin_and_userinfo_origin(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))  # type: ignore[attr-defined]
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))  # type: ignore[attr-defined]
    engine = ANTXSEngine()
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("eval('1')\n", encoding="utf-8")
    scan = engine.scan(
        ScanConfig(
            target=str(proj),
            offline=True,
            enabled_tools=["antxs-code-engine"],
            report_formats=["html"],
        )
    )
    fid = scan.findings[0].finding_id
    test_token = secrets.token_urlsafe(16)
    client = TestClient(
        create_dashboard_app(engine, auth_token=test_token),
        headers={"X-ANTXS-Token": test_token},
    )

    # IPv6 loopback host accepted
    assert client.get("/api/overview", headers={"host": "[::1]:8765"}).status_code == 200
    # Host spoofing rejected
    assert client.get("/api/overview", headers={"host": "127.0.0.1.evil.org"}).status_code == 403
    # Null origin rejected
    assert (
        client.post(
            f"/api/findings/{fid}/review", json={"status": "confirmed"}, headers={"origin": "null"}
        ).status_code
        == 403
    )
    # Userinfo origin trick rejected
    assert (
        client.post(
            f"/api/findings/{fid}/review",
            json={"status": "confirmed"},
            headers={"origin": "http://127.0.0.1@evil.com"},
        ).status_code
        == 403
    )
    # HTML report route serves restrictive script-blocking CSP
    rep = client.get(f"/reports/{scan.scan_id}/html")
    assert rep.status_code == 200
    assert "default-src 'none'" in rep.headers["Content-Security-Policy"]


def test_jwt_finding_states_metadata_only_disclaimer() -> None:
    def enc(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    tok = f"{enc({'alg': 'none', 'typ': 'JWT'})}.{enc({'sub': 'alice'})}.sig"
    findings = inspect_jwt_configuration(tok)
    assert findings
    assert all("TIDAK memverifikasi tanda tangan" in f.description for f in findings)


def test_dns_engine_collects_cname_mx_ns_and_handles_failure() -> None:
    target = ScopeManager().validate_target("example.com")
    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    def fake_dig(
        name: str,
        record_type: str = "TXT",
        timeout: float = 5.0,
        *,
        cancel_event: threading.Event | None = None,
    ) -> list[str]:
        return {
            "CNAME": ["alias.example.com."],
            "MX": ["10 mail.example.com."],
            "NS": ["ns1.example.com."],
            "TXT": ["v=spf1 -all"] if not name.startswith("_dmarc") else ["v=DMARC1; p=reject"],
            "CAA": ['0 issue "letsencrypt.org"'],
        }.get(record_type, [])

    with (
        patch("antxs.engines.dns_engine.resolve_host_bounded", return_value=fake_addr),
        patch("antxs.engines.dns_engine.shutil.which", return_value="/usr/bin/dig"),
        patch("antxs.engines.dns_engine._query_txt_dig", side_effect=fake_dig),
    ):
        res = run_dns_hygiene(target, offline=False)
    assert res.success is True
    assert "CNAME" in res.metadata["records"]
    assert "MX" in res.metadata["records"]
    assert "NS" in res.metadata["records"]


def test_tls_engine_against_ephemeral_loopback_cert(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=10))
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.tmp"
    key_file = tmp_path / "key.tmp"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def serve_twice() -> None:
        try:
            for _ in range(2):
                conn, _ = srv.accept()
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except OSError:
                    pass
                finally:
                    conn.close()
        finally:
            srv.close()

    t = threading.Thread(target=serve_twice, daemon=True)
    t.start()
    target = ScopeManager().validate_target(f"https://127.0.0.1:{port}/", allow_internal=True)
    res = run_tls_inspection(target, timeout=5.0)
    t.join(timeout=3)
    assert res.success is True
    titles = " | ".join(f.title for f in res.findings)
    assert "Verification Failure" in titles
    assert "Expiring Soon" in titles


def test_source_tree_has_no_unsafe_archive_extraction() -> None:
    src_root = Path(__file__).resolve().parents[2] / "src" / "antxs"
    for py_file in src_root.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {"extractall"}, (
                    f"{py_file}:{node.lineno} uses extractall!"
                )
