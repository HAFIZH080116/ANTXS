"""Regression tests ensuring DetectionEngine loops respect orchestrator context.deadline."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import ScanCancelledError
from antxs.core.models import (
    ResolvedTarget,
    ScanConfig,
    ScanProfile,
    ScanStatus,
    ScopeDefinition,
    TargetType,
)
from antxs.core.orchestrator import ScanOrchestrator
from antxs.database.manager import DatabaseManager
from antxs.engines.access_control_engine import AccessControlEngine
from antxs.engines.auth_engine import AuthSecurityEngine
from antxs.engines.base_engine import (
    DetectionEngine,
    EngineContext,
    HttpSnapshot,
    iter_safe_source_files,
)
from antxs.engines.cookie_engine import CookieSecurityEngine
from antxs.engines.injection_engine import InjectionDetectionEngine
from antxs.engines.request_security_engine import RequestSecurityEngine
from antxs.engines.session_engine import SessionSecurityEngine
from antxs.engines.ssrf_engine import SsrfDetectionEngine
from antxs.engines.xss_engine import XssDetectionEngine
from antxs.findings.normalizer import create_finding as real_create_finding
from antxs.reporting.generator import ReportGenerator
from antxs.security.scope import ScopeManager


def _local_ctx(
    proj: Path,
    *,
    deadline: float | None = None,
    cancel_event: threading.Event | None = None,
    timeout: float = 10.0,
) -> EngineContext:
    target = ResolvedTarget(
        raw_input=str(proj),
        normalized=str(proj),
        target_type=TargetType.LOCAL_PATH,
        is_internal=True,
    )
    return EngineContext(
        target=target,
        scope_manager=ScopeManager(ScopeDefinition(allow_internal=True)),
        profile=ScanProfile.QUICK,
        timeout=timeout,
        allow_internal=True,
        offline=True,
        cancel_event=cancel_event,
        deadline=deadline,
    )


def test_iter_safe_source_files_stops_on_deadline_and_raises_on_cancel(tmp_path: Path) -> None:
    (tmp_path / "a_first.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b_second.py").write_text("y = 2\n", encoding="utf-8")

    # Already expired deadline yields nothing and records deadline_hit without raising
    hit_start: list[bool] = []
    with patch("antxs.engines.base_engine.time.monotonic", return_value=50.0):
        items = list(iter_safe_source_files(tmp_path, deadline=10.0, deadline_hit=hit_start))
    assert items == []
    assert bool(hit_start) is True

    # Mid-iteration expiry preserves first yielded file and stops before second file
    clock = {"t": 0.0}
    hit_mid: list[bool] = []
    yielded: list[str] = []
    with patch("antxs.engines.base_engine.time.monotonic", side_effect=lambda: clock["t"]):
        for _path, rel, _src in iter_safe_source_files(
            tmp_path, deadline=5.0, deadline_hit=hit_mid
        ):
            yielded.append(rel)
            clock["t"] = 99.0
    assert yielded == ["a_first.py"]
    assert bool(hit_mid) is True

    # User cancellation still raises ScanCancelledError
    evt = threading.Event()
    evt.set()
    with pytest.raises(ScanCancelledError):
        list(iter_safe_source_files(tmp_path, cancel_event=evt, deadline=999.0))


_LOCAL_ENGINE_CASES: list[tuple[type[DetectionEngine], str, str]] = [
    (
        XssDetectionEngine,
        "antxs.engines.xss_engine.create_finding",
        "from markupsafe import Markup\ndef f(x):\n    return Markup(x)\n",
    ),
    (
        InjectionDetectionEngine,
        "antxs.engines.injection_engine.create_finding",
        "import os\ndef f(x):\n    os.system(x)\n",
    ),
    (
        SsrfDetectionEngine,
        "antxs.engines.ssrf_engine.create_finding",
        "import httpx\ndef f(url):\n    return httpx.get(url)\n",
    ),
    (
        AccessControlEngine,
        "antxs.engines.access_control_engine.create_finding",
        "@app.get('/admin/users')\ndef admin_users():\n    return []\n",
    ),
    (
        SessionSecurityEngine,
        "antxs.engines.session_engine.create_finding",
        "SESSION_COOKIE_SECURE = False\n",
    ),
    (
        AuthSecurityEngine,
        "antxs.engines.auth_engine.create_finding",
        "def chk():\n    return {'verify_signature': False}\n",
    ),
    (
        RequestSecurityEngine,
        "antxs.engines.request_security_engine.create_finding",
        "WTF_CSRF_ENABLED = False\n",
    ),
]


@pytest.mark.parametrize(("engine_cls", "create_target", "sample_code"), _LOCAL_ENGINE_CASES)
def test_all_local_detection_engines_stop_at_deadline_and_preserve_findings(
    tmp_path: Path,
    engine_cls: type[DetectionEngine],
    create_target: str,
    sample_code: str,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a_first.py").write_text(sample_code, encoding="utf-8")
    (proj / "b_second.py").write_text(sample_code, encoding="utf-8")

    clock = {"t": 0.0}

    def _create_then_expire(*args: Any, **kwargs: Any) -> Any:
        finding = real_create_finding(*args, **kwargs)
        clock["t"] = 100.0
        return finding

    engine = engine_cls()
    ctx = _local_ctx(proj, deadline=5.0)
    with (
        patch("antxs.engines.base_engine.time.monotonic", side_effect=lambda: clock["t"]),
        patch(create_target, side_effect=_create_then_expire),
    ):
        res = engine.run(ctx)

    assert res.success is True
    assert res.metadata.get("truncated_by_deadline") is True
    assert any("batas waktu" in w.lower() for w in res.warnings)
    assert len(res.findings) >= 1
    assert all(f.location.startswith("a_first.py") for f in res.findings)


@pytest.mark.parametrize(("engine_cls", "_create_target", "sample_code"), _LOCAL_ENGINE_CASES)
def test_user_cancellation_still_raises_in_local_engines(
    tmp_path: Path,
    engine_cls: type[DetectionEngine],
    _create_target: str,
    sample_code: str,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a_first.py").write_text(sample_code, encoding="utf-8")
    evt = threading.Event()
    evt.set()

    engine = engine_cls()
    ctx = _local_ctx(proj, cancel_event=evt, deadline=999.0)
    with pytest.raises(ScanCancelledError):
        engine.run(ctx)


def test_xss_safe_marker_bounds_request_timeout_and_truncates_on_deadline() -> None:
    mgr = ScopeManager(
        ScopeDefinition(allow_internal=True, allowed_urls=["http://127.0.0.1:8080/"])
    )
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/search?a=1&b=2&c=3",
        normalized="http://127.0.0.1:8080/search?a=1&b=2&c=3",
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
    ctx = EngineContext(
        target=target,
        scope_manager=mgr,
        profile=ScanProfile.ADVANCED,
        timeout=10.0,
        authorize_active=True,
        allow_internal=True,
        rate_limit_rps=1.0,
        deadline=0.4,
        http_snapshot=snap,
    )

    clock = {"t": 0.0}
    seen_timeouts: list[float | None] = []
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client

    def _get_reflect_and_expire(url: str, **kwargs: Any) -> MagicMock:
        t_obj = kwargs.get("timeout")
        seen_timeouts.append(t_obj.read if t_obj is not None else None)
        marker_val = url.split("a=")[1].split("&")[0]
        clock["t"] = 99.0
        r = MagicMock()
        r.headers = {"content-type": "text/html"}
        r.text = f"<html><p>{marker_val}</p></html>"
        return r

    mock_client.get.side_effect = _get_reflect_and_expire
    engine = XssDetectionEngine()

    with (
        patch("antxs.engines.base_engine.time.monotonic", side_effect=lambda: clock["t"]),
        patch("antxs.engines.xss_engine.create_scoped_http_transport") as mock_transport,
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
        patch("antxs.engines.xss_engine.time.sleep") as mock_sleep,
    ):
        res = engine.run(ctx)

    assert res.success is True
    assert res.metadata["safe_marker_params_tested"] == 1
    assert res.metadata.get("truncated_by_deadline") is True
    assert any("batas waktu" in w.lower() for w in res.warnings)
    assert mock_client.get.call_count == 1
    assert mock_sleep.call_count == 0
    assert 0.0 < mock_transport.call_args.kwargs["dns_timeout"] <= 0.4
    assert len(seen_timeouts) == 1 and seen_timeouts[0] is not None
    assert 0.0 < seen_timeouts[0] <= 0.4
    assert any("'a'" in f.title for f in res.findings)

    # Already-expired deadline before run() performs zero network requests
    clock["t"] = 99.0
    mock_client.get.reset_mock()
    with (
        patch("antxs.engines.base_engine.time.monotonic", side_effect=lambda: clock["t"]),
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
    ):
        res_expired = engine.run(ctx)
    assert res_expired.success is True
    assert res_expired.metadata["truncated_by_deadline"] is True
    assert res_expired.metadata["safe_marker_params_tested"] == 0
    assert mock_client.get.call_count == 0


def test_xss_safe_marker_uses_context_deadline_not_new_local_deadline() -> None:
    mgr = ScopeManager(
        ScopeDefinition(allow_internal=True, allowed_urls=["http://127.0.0.1:8080/"])
    )
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/search?a=1&b=2&c=3",
        normalized="http://127.0.0.1:8080/search?a=1&b=2&c=3",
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
    # Per-request timeout is 0.2s, while orchestrator deadline is 5.0s.
    ctx = EngineContext(
        target=target,
        scope_manager=mgr,
        profile=ScanProfile.ADVANCED,
        timeout=0.2,
        authorize_active=True,
        allow_internal=True,
        rate_limit_rps=100.0,
        deadline=5.0,
        http_snapshot=snap,
    )
    clock = {"t": 0.0}
    seen_timeouts: list[float] = []
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client

    def _step_clock(_url: str, **kwargs: Any) -> MagicMock:
        t_obj = kwargs.get("timeout")
        assert t_obj is not None and t_obj.read is not None
        seen_timeouts.append(t_obj.read)
        # First call advances to 1.0 (> context.timeout 0.2, still < context.deadline 5.0).
        # Second call expires the orchestrator deadline.
        clock["t"] = 1.0 if len(seen_timeouts) == 1 else 6.0
        r = MagicMock()
        r.headers = {"content-type": "text/html"}
        r.text = "<html>ok</html>"
        return r

    mock_client.get.side_effect = _step_clock
    with (
        patch("antxs.engines.base_engine.time.monotonic", side_effect=lambda: clock["t"]),
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
        patch("antxs.engines.xss_engine.time.sleep"),
    ):
        res = XssDetectionEngine().run(ctx)

    # Param 'b' still ran after 1.0s; param 'c' stopped once t reached deadline 5.0s.
    assert res.metadata["safe_marker_params_tested"] == 2
    assert res.metadata.get("truncated_by_deadline") is True
    assert all(0.0 < val <= 0.2 for val in seen_timeouts)


def test_orchestrator_records_partial_for_deadline_and_cancelled_for_user_cancel(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    sample = "from markupsafe import Markup\ndef f(x):\n    return Markup(x)\n"
    (proj / "a_first.py").write_text(sample, encoding="utf-8")
    (proj / "b_second.py").write_text(sample, encoding="utf-8")

    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(), db=db, reporter=reporter, disabled_tools=[])

    # A. Deadline expiry inside XssDetectionEngine -> PARTIAL (not CANCELLED), findings preserved
    clock = {"t": 0.0}

    def _create_then_expire(*args: Any, **kwargs: Any) -> Any:
        finding = real_create_finding(*args, **kwargs)
        clock["t"] = 99.0
        return finding

    cfg = ScanConfig(
        target=str(proj),
        profile=ScanProfile.QUICK,
        offline=True,
        timeout_seconds=10,
        generate_reports=False,
        enabled_tools=["antxs-xss-engine"],
        scope=ScopeDefinition(allow_internal=True),
    )
    with (
        patch("antxs.core.orchestrator.time.monotonic", side_effect=lambda: clock["t"]),
        patch("antxs.engines.base_engine.time.monotonic", side_effect=lambda: clock["t"]),
        patch("antxs.engines.xss_engine.create_finding", side_effect=_create_then_expire),
    ):
        rec_partial = orch.run_scan(cfg)

    assert rec_partial.status == ScanStatus.PARTIAL
    assert rec_partial.total_findings >= 1
    assert any("batas waktu" in lim.lower() for lim in rec_partial.limitations)
    assert all(f.location.startswith("a_first.py") for f in rec_partial.findings)

    # B. User cancellation inside XssDetectionEngine -> CANCELLED (not PARTIAL)
    cancel_evt = threading.Event()

    def _create_then_cancel(*args: Any, **kwargs: Any) -> Any:
        finding = real_create_finding(*args, **kwargs)
        cancel_evt.set()
        return finding

    with patch("antxs.engines.xss_engine.create_finding", side_effect=_create_then_cancel):
        rec_cancelled = orch.run_scan(cfg, cancel_event=cancel_evt)

    assert rec_cancelled.status == ScanStatus.CANCELLED
    assert rec_cancelled.total_findings == 0 or rec_cancelled.status == ScanStatus.CANCELLED


def test_cookie_security_engine_remains_functional() -> None:
    target = ResolvedTarget(
        raw_input="https://app.example.test/",
        normalized="https://app.example.test/",
        target_type=TargetType.URL,
        host="app.example.test",
        scheme="https",
    )
    snap = HttpSnapshot(
        url=target.normalized,
        final_url=target.normalized,
        status_code=200,
        headers={},
        set_cookie_headers=["sessionid=dummy_non_secret_value; Path=/"],
    )
    ctx = EngineContext(target=target, scope_manager=ScopeManager(), http_snapshot=snap)
    res = CookieSecurityEngine().run(ctx)
    assert res.success is True
    assert res.metadata["cookies_inspected"] == 1
    assert any("Secure" in f.title for f in res.findings)
    assert any("HttpOnly" in f.title for f in res.findings)
