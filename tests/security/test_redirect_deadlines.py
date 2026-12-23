"""Regression tests for redirect deadline and cancellation propagation."""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import ScanCancelledError
from antxs.core.models import (
    ResolvedTarget,
    ScanConfig,
    ScanProfile,
    ScopeDefinition,
    TargetType,
    ToolExecutionResult,
)
from antxs.core.orchestrator import ScanOrchestrator
from antxs.database.manager import DatabaseManager
from antxs.engines.base_engine import EngineContext, HttpSnapshot
from antxs.engines.web_passive import fetch_http_snapshot, run_web_passive_scan
from antxs.engines.xss_engine import check_safe_marker_reflection
from antxs.reporting.generator import ReportGenerator
from antxs.security.scope import ScopeManager


def _addr(ip: str, port: int = 443) -> list[tuple[Any, Any, Any, Any, tuple[Any, ...]]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]


def _start_redirect_server(redirect_to: str) -> tuple[ThreadingHTTPServer, threading.Thread, int]:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/final":
                body = b"<html>ok</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(302)
            self.send_header("Location", redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port


def _stop_server(server: ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def test_web_passive_forwards_deadline_and_cancel_event_to_redirect_check() -> None:
    mgr = ScopeManager(ScopeDefinition(allow_internal=True))
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/start",
        normalized="http://127.0.0.1:8080/start",
        target_type=TargetType.URL,
        host="127.0.0.1",
        port=8080,
        scheme="http",
        is_internal=True,
    )
    cancel_evt = threading.Event()
    deadline = time.monotonic() + 3.0

    redirect_resp = httpx.Response(
        302,
        headers={"Location": "http://127.0.0.1:8080/final"},
        request=httpx.Request("GET", "http://127.0.0.1:8080/start"),
    )
    mock_client = MagicMock()
    mock_client.get.return_value = redirect_resp
    mock_client.__enter__.return_value = mock_client

    with (
        patch("antxs.engines.web_passive.httpx.Client", return_value=mock_client),
        patch.object(mgr, "is_redirect_in_scope", return_value=(False, "stopped")) as mock_redir,
    ):
        snap, warnings, err = fetch_http_snapshot(
            target,
            mgr,
            timeout=10.0,
            allow_internal=True,
            cancel_event=cancel_evt,
            deadline=deadline,
        )

    assert err is None and snap is not None
    assert mock_redir.call_count == 1
    assert mock_redir.call_args.kwargs["deadline"] == pytest.approx(deadline)
    assert mock_redir.call_args.kwargs["cancel_event"] is cancel_evt
    assert any("Redirect dihentikan" in w for w in warnings)

    # Also verify run_web_passive_scan forwards deadline & cancel_event into fetch_http_snapshot
    with patch(
        "antxs.engines.web_passive.fetch_http_snapshot",
        return_value=(None, [], "stop"),
    ) as mock_fetch:
        run_web_passive_scan(
            target,
            mgr,
            timeout=10.0,
            allow_internal=True,
            cancel_event=cancel_evt,
            deadline=deadline,
        )
    assert mock_fetch.call_args.kwargs["deadline"] == pytest.approx(deadline)
    assert mock_fetch.call_args.kwargs["cancel_event"] is cancel_evt


def test_xss_engine_forwards_deadline_and_cancel_event_to_redirect_check() -> None:
    mgr = ScopeManager(
        ScopeDefinition(allow_internal=True, allowed_urls=["http://127.0.0.1:8080/"])
    )
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/search?a=1&b=2",
        normalized="http://127.0.0.1:8080/search?a=1&b=2",
        target_type=TargetType.URL,
        host="127.0.0.1",
        port=8080,
        scheme="http",
        is_internal=True,
    )
    snap = HttpSnapshot(
        url=target.normalized,
        final_url=target.normalized,
        status_code=200,
        headers={},
        body="",
        content_type="text/html",
    )
    cancel_evt = threading.Event()
    deadline = time.monotonic() + 4.0
    ctx = EngineContext(
        target=target,
        scope_manager=mgr,
        profile=ScanProfile.ADVANCED,
        timeout=10.0,
        authorize_active=True,
        allow_internal=True,
        rate_limit_rps=100.0,
        cancel_event=cancel_evt,
        deadline=deadline,
        http_snapshot=snap,
    )
    mock_resp = MagicMock()
    mock_resp.headers = {"content-type": "text/html"}
    mock_resp.text = "<html>ok</html>"
    mock_client = MagicMock()
    mock_client.get.return_value = mock_resp
    mock_client.__enter__.return_value = mock_client

    with (
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
        patch.object(mgr, "is_redirect_in_scope", return_value=(True, "OK")) as mock_redir,
    ):
        _findings, tested = check_safe_marker_reflection(ctx)

    assert tested == 2
    assert mock_redir.call_count == 2
    for call in mock_redir.call_args_list:
        assert call.kwargs["deadline"] == deadline
        assert call.kwargs["cancel_event"] is cancel_evt


def test_redirect_dns_uses_short_remaining_deadline_not_default_timeout() -> None:
    mgr = ScopeManager()
    origin = mgr.validate_target("https://example.test/")
    short_deadline = time.monotonic() + 0.35

    with patch(
        "antxs.security.scope.resolve_host_bounded", return_value=_addr("93.184.216.34")
    ) as mock_res:
        ok, reason = mgr.is_redirect_in_scope(
            origin,
            "https://example.test/next",
            resolve_dns=True,
            deadline=short_deadline,
        )

    assert ok is True and reason == "OK"
    assert mock_res.call_count == 1
    assert 0.0 < mock_res.call_args.kwargs["timeout"] <= 0.4


def test_cancellation_during_redirect_propagates_unmodified() -> None:
    mgr = ScopeManager(ScopeDefinition(allow_internal=True))
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/start",
        normalized="http://127.0.0.1:8080/start",
        target_type=TargetType.URL,
        host="127.0.0.1",
        port=8080,
        scheme="http",
        is_internal=True,
    )
    redirect_resp = httpx.Response(
        302,
        headers={"Location": "http://127.0.0.1:8080/final"},
        request=httpx.Request("GET", "http://127.0.0.1:8080/start"),
    )
    mock_client = MagicMock()
    mock_client.get.return_value = redirect_resp
    mock_client.__enter__.return_value = mock_client

    with (
        patch("antxs.engines.web_passive.httpx.Client", return_value=mock_client),
        patch.object(
            mgr,
            "is_redirect_in_scope",
            side_effect=ScanCancelledError("cancelled during redirect"),
        ),
        pytest.raises(ScanCancelledError),
    ):
        fetch_http_snapshot(target, mgr, allow_internal=True, cancel_event=threading.Event())

    # Also in XSS engine
    snap = HttpSnapshot(
        url="http://127.0.0.1:8080/search?a=1",
        final_url="http://127.0.0.1:8080/search?a=1",
        status_code=200,
        headers={},
        body="",
        content_type="text/html",
    )
    ctx = EngineContext(
        target=target,
        scope_manager=mgr,
        profile=ScanProfile.ADVANCED,
        authorize_active=True,
        allow_internal=True,
        cancel_event=threading.Event(),
        http_snapshot=snap,
    )
    with (
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
        patch.object(
            mgr,
            "is_redirect_in_scope",
            side_effect=ScanCancelledError("cancelled in xss redirect"),
        ),
        pytest.raises(ScanCancelledError),
    ):
        check_safe_marker_reflection(ctx)


def test_redirect_deadline_stops_next_hop_and_keeps_collected_findings() -> None:
    # A. web_passive fetch_http_snapshot stops before second redirect hop & caps sleep
    server, thread, port = _start_redirect_server("/final")
    try:
        mgr = ScopeManager(
            ScopeDefinition(allow_internal=True, allowed_urls=[f"http://127.0.0.1:{port}/"])
        )
        target = mgr.validate_target(f"http://127.0.0.1:{port}/start", allow_internal=True)
        clock = {"t": 0.0}

        def _expire_on_redirect(*_args: Any, **_kwargs: Any) -> tuple[bool, str]:
            clock["t"] = 99.0
            return True, "OK"

        with (
            patch("antxs.engines.web_passive.time.monotonic", side_effect=lambda: clock["t"]),
            patch.object(mgr, "is_redirect_in_scope", side_effect=_expire_on_redirect),
            patch("antxs.engines.web_passive.time.sleep") as mock_sleep,
        ):
            snap, warnings, err = fetch_http_snapshot(
                target,
                mgr,
                timeout=10.0,
                rate_limit_rps=0.5,
                allow_internal=True,
                deadline=5.0,
            )

        assert err is None and snap is not None
        assert snap.redirect_chain == []
        assert snap.final_url == f"http://127.0.0.1:{port}/start"
        assert mock_sleep.call_count == 0
        assert any("batas waktu" in w.lower() for w in warnings)
    finally:
        _stop_server(server, thread)

    # B. XSS engine stops before second payload on deadline expiry (NOT ScanCancelledError)
    # and preserves finding gathered from the first parameter!
    mgr_xss = ScopeManager(
        ScopeDefinition(allow_internal=True, allowed_urls=["http://127.0.0.1:8080/"])
    )
    t_xss = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/search?a=1&b=2&c=3",
        normalized="http://127.0.0.1:8080/search?a=1&b=2&c=3",
        target_type=TargetType.URL,
        host="127.0.0.1",
        port=8080,
        scheme="http",
        is_internal=True,
    )
    snap_xss = HttpSnapshot(
        url=t_xss.normalized,
        final_url=t_xss.normalized,
        status_code=200,
        headers={},
        body="",
        content_type="text/html",
    )
    ctx_xss = EngineContext(
        target=t_xss,
        scope_manager=mgr_xss,
        profile=ScanProfile.ADVANCED,
        timeout=10.0,
        authorize_active=True,
        allow_internal=True,
        rate_limit_rps=1.0,
        deadline=5.0,
        http_snapshot=snap_xss,
    )
    now_xss = {"t": 0.0}
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client

    def _get_reflect_then_expire(url: str, **_kwargs: Any) -> MagicMock:
        # Extract the harmless marker value sent for param 'a' and echo it back
        marker_val = url.split("a=")[1].split("&")[0]
        now_xss["t"] = 100.0
        r = MagicMock()
        r.headers = {"content-type": "text/html"}
        r.text = f"<html><p>{marker_val}</p></html>"
        return r

    mock_client.get.side_effect = _get_reflect_then_expire
    with (
        patch("antxs.engines.xss_engine.time.monotonic", side_effect=lambda: now_xss["t"]),
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
        patch("antxs.engines.xss_engine.time.sleep") as mock_sleep,
    ):
        findings, tested = check_safe_marker_reflection(ctx_xss)

    assert tested == 1
    assert mock_sleep.call_count == 0
    assert len(findings) == 1
    assert "'a'" in findings[0].title


def test_orchestrator_propagates_global_deadline_into_engine_contexts(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])

    captured_deadlines: list[float | None] = []

    class _CaptureEngine:
        name = "antxs-cookie-engine"
        version = "1.1.0"

        def run(self, context: EngineContext) -> ToolExecutionResult:
            captured_deadlines.append(context.deadline)
            return ToolExecutionResult(tool_name=self.name, tool_version="1.1.0", success=True)

    cfg_web = ScanConfig(
        target="http://127.0.0.1:9999/",
        profile=ScanProfile.QUICK,
        allow_internal=True,
        timeout_seconds=12,
        generate_reports=False,
        enabled_tools=["antxs-cookie-engine"],
        scope=ScopeDefinition(allow_internal=True),
    )
    snap = HttpSnapshot(
        url="http://127.0.0.1:9999/",
        final_url="http://127.0.0.1:9999/",
        status_code=200,
        headers={},
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", return_value=100.0),
        patch(
            "antxs.core.orchestrator.fetch_http_snapshot",
            return_value=(snap, [], None),
        ) as mock_fetch,
        patch("antxs.core.orchestrator.CookieSecurityEngine", return_value=_CaptureEngine()),
    ):
        orch.run_scan(cfg_web)

    assert mock_fetch.call_args.kwargs["deadline"] == pytest.approx(112.0)
    assert captured_deadlines == [pytest.approx(112.0)]

    # Local engine EngineContext also receives the same global deadline
    proj = tmp_path / "proj"
    proj.mkdir()
    captured_local: list[float | None] = []

    class _CaptureLocalEngine:
        name = "antxs-ssrf-engine"
        version = "1.1.0"

        def run(self, context: EngineContext) -> ToolExecutionResult:
            captured_local.append(context.deadline)
            return ToolExecutionResult(tool_name=self.name, tool_version="1.1.0", success=True)

    cfg_local = ScanConfig(
        target=str(proj),
        profile=ScanProfile.QUICK,
        offline=True,
        timeout_seconds=17,
        generate_reports=False,
        enabled_tools=["antxs-ssrf-engine"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", return_value=50.0),
        patch("antxs.core.orchestrator.SsrfDetectionEngine", return_value=_CaptureLocalEngine()),
    ):
        orch.run_scan(cfg_local)

    assert captured_local == [pytest.approx(67.0)]
