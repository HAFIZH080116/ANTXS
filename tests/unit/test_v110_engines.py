"""Comprehensive unit tests for ANTXS v1.1.0 built-in detection engines & correlation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from antxs.core.models import (
    Confidence,
    ResolvedTarget,
    ScanProfile,
    ScopeDefinition,
    Severity,
    TargetType,
    VerificationStatus,
)
from antxs.engines.access_control_engine import analyze_access_control_source
from antxs.engines.api_engine import analyze_openapi_document, prepare_graphql_assessment
from antxs.engines.auth_engine import analyze_auth_source
from antxs.engines.base_engine import EngineContext, HttpSnapshot
from antxs.engines.code_engine import run_local_code_scan
from antxs.engines.cookie_engine import analyze_cookies_snapshot, parse_set_cookie
from antxs.engines.injection_engine import (
    analyze_injection_http_passive,
    analyze_injection_source,
)
from antxs.engines.request_security_engine import (
    analyze_request_security_snapshot,
    analyze_request_security_source,
)
from antxs.engines.session_engine import analyze_session_source
from antxs.engines.ssrf_engine import analyze_ssrf_source, evaluate_outbound_url_policy
from antxs.engines.xss_engine import (
    analyze_xss_html_passive,
    analyze_xss_source,
    check_safe_marker_reflection,
)
from antxs.findings.correlation import correlate_findings
from antxs.findings.normalizer import create_finding
from antxs.findings.risk import calculate_risk_score, prioritize_findings
from antxs.security.scope import ScopeManager


def _make_snapshot(
    url: str = "https://app.example.test/",
    headers: dict[str, str] | None = None,
    cookies: list[str] | None = None,
    body: str = "",
    content_type: str = "text/html; charset=utf-8",
) -> HttpSnapshot:
    return HttpSnapshot(
        url=url,
        final_url=url,
        status_code=200,
        headers=headers or {},
        set_cookie_headers=cookies or [],
        body=body,
        content_type=content_type,
    )


def test_cookie_engine_redacts_values_and_checks_attributes() -> None:
    dummy_cookie_val = "SyntheticCookieValue98765"
    far_future = (datetime.now(UTC) + timedelta(days=500)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    snap = _make_snapshot(
        url="https://sub.example.test/login?PHPSESSID=leakedsession12345",
        cookies=[
            f"sessionid={dummy_cookie_val}; Domain=.example.test; Expires={far_future}",
            "sessionid=AnotherSyntheticValue54321; Path=/",
            "__Host-auth=SyntheticHostValXYZ; Domain=sub.example.test; Path=/app",
        ],
    )
    findings = analyze_cookies_snapshot(snap, asset="sub.example.test")
    titles = " | ".join(f.title for f in findings)
    all_text = " ".join(f.evidence + f.description for f in findings)

    assert dummy_cookie_val not in all_text
    assert "AnotherSyntheticValue54321" not in all_text
    assert "SyntheticHostValXYZ" not in all_text
    assert "Missing Secure Attribute" in titles
    assert "Missing HttpOnly Attribute" in titles
    assert "Missing SameSite Attribute" in titles
    assert "Duplicate Cookie Name" in titles
    assert "Invalid __Host- Cookie Prefix" in titles
    assert "Overly Broad Cookie Domain" in titles
    assert "Long-Lived Session Cookie" in titles
    assert "URL Query String" in titles
    assert all(f.category == "cookie" for f in findings)


def test_cookie_engine_handles_samesite_none_and_secure_prefix() -> None:
    parsed = parse_set_cookie("__Secure-sid=abc123; SameSite=None")
    assert parsed is not None
    assert parsed.name == "__Secure-sid"
    assert "abc123" not in parsed.redacted_summary
    snap = _make_snapshot(cookies=["__Secure-sid=abc123; SameSite=None"])
    titles = [f.title for f in analyze_cookies_snapshot(snap, asset="app.example.test")]
    assert any("__Secure- Cookie Prefix" in t for t in titles)
    assert any("SameSite=None Without Secure" in t for t in titles)


def test_session_auth_access_control_source_engines(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                "SESSION_COOKIE_SECURE = False",
                "SESSION_COOKIE_HTTPONLY = False",
                "def decode_tok(t):",
                "    return jwt.decode(t, options={'verify_signature': False})",
                "def reset():",
                "    reset_token = str(random.randint(1000, 9999))",
                "    return reset_token",
                "@app.get('/admin/users')",
                "def list_users():",
                "    return []",
                "@app.get('/items/{item_id}')",
                "def get_item(item_id: int):",
                "    return db.get(item_id)",
            ]
        ),
        encoding="utf-8",
    )
    ctx = EngineContext(
        target=ResolvedTarget(
            raw_input=str(tmp_path),
            normalized=str(tmp_path),
            target_type=TargetType.LOCAL_PATH,
        ),
        scope_manager=ScopeManager(ScopeDefinition()),
    )
    sess_findings = analyze_session_source(tmp_path, context=ctx)
    auth_findings = analyze_auth_source(tmp_path, context=ctx)
    ac_findings = analyze_access_control_source(tmp_path, context=ctx)

    assert len(sess_findings) >= 2
    assert any("verify_signature" in f.title or "JWT Signature" in f.title for f in auth_findings)
    assert any("Predictable" in f.title for f in auth_findings)
    assert any("Admin" in f.title or "/admin" in f.evidence for f in ac_findings)
    assert all(f.verification_status == VerificationStatus.POTENTIAL for f in auth_findings)


def test_xss_engine_static_and_passive_never_overclaims_confirmed(tmp_path: Path) -> None:
    (tmp_path / "view.py").write_text(
        "from markupsafe import Markup\n"
        "from jinja2 import Environment\n"
        "env = Environment(autoescape=False)\n"
        "def render(name):\n"
        "    return Markup('<b>' + name + '</b>')\n",
        encoding="utf-8",
    )
    (tmp_path / "ui.js").write_text(
        "el.innerHTML = req.query.q;\nconst v = eval(userInput);\n",
        encoding="utf-8",
    )
    (tmp_path / "comp.php").write_text(
        "<?php echo $_GET['name']; ?>\n",
        encoding="utf-8",
    )
    findings, scanned = analyze_xss_source(tmp_path)
    assert scanned == 3
    titles = " | ".join(f.title for f in findings)
    assert "Markup()" in titles
    assert "Jinja2 Environment" in titles
    assert "innerHTML" in titles
    assert "eval" in titles
    assert "PHP Unencoded" in titles
    assert all(f.verification_status != VerificationStatus.CONFIRMED for f in findings)

    snap = _make_snapshot(
        body="<html><body onclick='go()'><script>x.innerHTML=a;</script></body></html>",
        headers={},
    )
    p_findings = analyze_xss_html_passive(snap, asset="app.example.test")
    assert any("Inline HTML Event" in f.title for f in p_findings)
    assert any("DOM Sink" in f.title for f in p_findings)
    assert any("Without Content-Security-Policy" in f.title for f in p_findings)


def test_xss_safe_marker_requires_authorization_and_profile() -> None:
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/search?q=hello",
        normalized="http://127.0.0.1:8080/search?q=hello",
        target_type=TargetType.URL,
        host="127.0.0.1",
        port=8080,
        is_internal=True,
    )
    scope = ScopeDefinition(allow_internal=True, allowed_urls=["http://127.0.0.1:8080/"])
    snap = _make_snapshot(url="http://127.0.0.1:8080/search?q=hello")

    # Blocked on QUICK or unauthorized
    ctx_quick = EngineContext(
        target=target,
        scope_manager=ScopeManager(scope),
        profile=ScanProfile.QUICK,
        authorize_active=False,
        allow_internal=True,
        http_snapshot=snap,
    )
    findings_q, tested_q = check_safe_marker_reflection(ctx_quick)
    assert findings_q == [] and tested_q == 0

    # Authorized ADVANCED sends harmless marker only (mocked response)
    ctx_adv = EngineContext(
        target=target,
        scope_manager=ScopeManager(scope),
        profile=ScanProfile.ADVANCED,
        authorize_active=True,
        allow_internal=True,
        http_snapshot=snap,
    )

    def fake_get(url: str, **_kwargs: object) -> MagicMock:
        assert "<script" not in url.lower()
        assert "antxsref" in url
        marker_val = url.split("q=")[1].split("&")[0]
        resp = MagicMock()
        resp.headers = {"content-type": "text/html"}
        resp.text = f'<input value="{marker_val}">'
        return resp

    mock_client = MagicMock()
    mock_client.get.side_effect = fake_get
    mock_client.__enter__.return_value = mock_client
    with patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client):
        findings_a, tested_a = check_safe_marker_reflection(ctx_adv)

    assert tested_a == 1
    assert len(findings_a) == 1
    assert findings_a[0].context == "html_attribute"
    assert findings_a[0].verification_status == VerificationStatus.POTENTIAL


def test_injection_engine_static_and_passive(tmp_path: Path) -> None:
    (tmp_path / "db.py").write_text(
        "import os, marshal\n"
        "from flask import render_template_string\n"
        "def q(cur, uid):\n"
        "    cur.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        "    os.system('ls ' + uid)\n"
        "    marshal.loads(uid)\n"
        "    return render_template_string(uid)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        "const s = 'SELECT * FROM t WHERE a=' + req.query.a;\nchild_process.exec(cmd);\n",
        encoding="utf-8",
    )
    findings, scanned = analyze_injection_source(tmp_path)
    assert scanned == 2
    titles = " | ".join(f.title for f in findings)
    assert "SQL Injection" in titles
    assert "os.system" in titles
    assert "marshal.loads" in titles
    assert "Server-Side Template Injection" in titles
    assert "Command Execution Sink" in titles
    assert all(f.verification_status == VerificationStatus.POTENTIAL for f in findings)

    snap = _make_snapshot(body="ERROR: syntax error at or near psycopg2.errors.SyntaxError")
    p_findings = analyze_injection_http_passive(snap, asset="app.example.test")
    assert any("PostgreSQL" in f.title for f in p_findings)


def test_request_security_engine_passive_and_source(tmp_path: Path) -> None:
    snap = _make_snapshot(
        url="https://app.example.test/profile",
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "Content-Security-Policy": "script-src * data:",
            "Strict-Transport-Security": "max-age=3600",
        },
        cookies=["session=abc123"],
        body="<form method='POST' action='/update'><input name='email'></form>",
    )
    p_findings = analyze_request_security_snapshot(snap, asset="app.example.test")
    titles = " | ".join(f.title for f in p_findings)
    assert "Anti-CSRF Token" in titles
    assert "CORS Wildcard Combined With Credentials" in titles
    assert "CSP Directives" in titles
    assert "Short HSTS" in titles
    assert "Cache-Control: no-store" in titles

    (tmp_path / "views.py").write_text(
        "@csrf_exempt\ndef save(): pass\nCORS_ALLOW_ALL_ORIGINS = True\n",
        encoding="utf-8",
    )
    s_findings, _ = analyze_request_security_source(tmp_path)
    assert len(s_findings) == 2


def test_ssrf_engine_static_and_local_policy_helper(tmp_path: Path) -> None:
    (tmp_path / "fetch.py").write_text(
        "import requests\n"
        "def grab(url):\n"
        "    return requests.get(url, allow_redirects=True)\n"
        "META = 'http://169.254.169.254/latest/meta-data/'\n",
        encoding="utf-8",
    )
    findings, scanned = analyze_ssrf_source(tmp_path)
    assert scanned == 1
    assert any("Potential SSRF" in f.title and f.severity == Severity.HIGH for f in findings)
    assert any("Cloud Metadata" in f.title for f in findings)

    mgr = ScopeManager(ScopeDefinition())
    ok1, _ = evaluate_outbound_url_policy("http://169.254.169.254/latest/", mgr)
    ok2, _ = evaluate_outbound_url_policy("http://[::ffff:169.254.169.254]/latest/", mgr)
    assert ok1 is False
    assert ok2 is False


def test_extended_api_and_code_engines(tmp_path: Path) -> None:
    doc = {
        "openapi": "3.0.3",
        "components": {
            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
            "schemas": {
                "UserOut": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}, "password_hash": {"type": "string"}},
                }
            },
        },
        "paths": {
            "/admin/users": {
                "get": {
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/UserOut"}
                                }
                            }
                        }
                    },
                },
                "post": {
                    "security": [],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"role": {"type": "string"}},
                                }
                            }
                        }
                    },
                },
            }
        },
    }
    api_findings = analyze_openapi_document(doc, source_label="openapi.yaml")
    titles = " | ".join(f.title for f in api_findings)
    assert "Administrative/Internal" in titles
    assert "Excessive Response Schema" in titles
    assert "Unbounded Properties" in titles
    assert "Inconsistent Authentication" in titles
    gql_hook = prepare_graphql_assessment("schema.graphql")
    assert gql_hook["status"] == "architecture_ready"
    assert gql_hook["active_introspection_executed"] is False

    (tmp_path / "upload.py").write_text(
        "DEBUG = True\nALLOWED_HOSTS = ['*']\n"
        "def dl(): return send_file(request.args['p'])\n"
        "def up(f): f.save('/tmp/' + f.filename)\n",
        encoding="utf-8",
    )
    target = ResolvedTarget(
        raw_input=str(tmp_path),
        normalized=str(tmp_path),
        target_type=TargetType.LOCAL_PATH,
    )
    code_res = run_local_code_scan(target)
    c_titles = " | ".join(f.title for f in code_res.findings)
    assert "Path Traversal" in c_titles
    assert "Unsafe File Upload" in c_titles
    assert "Insecure Debug" in c_titles


def test_correlation_and_risk_bonus_never_fabricates_cvss() -> None:
    f_xss = create_finding(
        title="DOM XSS Sink: innerHTML",
        category="xss",
        affected_asset="app.test",
        location="ui.js:10",
        discovery_tool="antxs-xss-engine",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description="Direct innerHTML assignment.",
        impact="Potential DOM XSS.",
        remediation="Use textContent.",
    )
    f_cookie = create_finding(
        title="Cookie 'sid' Missing HttpOnly Attribute",
        category="cookie",
        affected_asset="app.test",
        location="https://app.test/",
        discovery_tool="antxs-cookie-engine",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        description="Cookie lacks HttpOnly.",
        impact="Accessible to JS if XSS occurs.",
        remediation="Set HttpOnly flag.",
    )
    base_score = calculate_risk_score(f_cookie)
    correlated, groups = correlate_findings([f_xss, f_cookie])
    assert len(groups) == 1
    assert groups[0]["rule_id"] == "xss_cookie_exposure"
    assert "BUKAN bukti eksploitasi" in groups[0]["explanation"]
    assert all(f.cvss_score is None for f in correlated)

    prioritized = prioritize_findings(correlated)
    cookie_after = next(f for f in prioritized if "HttpOnly" in f.title)
    assert cookie_after.risk_score > base_score
    assert cookie_after.correlation_group_id == "CORR-001"
