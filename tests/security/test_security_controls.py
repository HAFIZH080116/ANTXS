"""Security tests verifying safe subprocess execution, XSS escaping, and privacy invariants."""

from __future__ import annotations

from pathlib import Path

import pytest

from antxs.core.exceptions import ToolExecutionError
from antxs.core.models import ScanProfile, ScanRecord, ScanStatus, Severity, TargetType, utc_now
from antxs.core.subprocess_runner import run_safe_subprocess, validate_command_args
from antxs.findings.normalizer import create_finding
from antxs.reporting.html_report import generate_html_report


def test_subprocess_rejects_shell_strings_and_null_bytes() -> None:
    with pytest.raises(ToolExecutionError):
        validate_command_args("echo hello")  # type: ignore[arg-type]
    with pytest.raises(ToolExecutionError):
        validate_command_args(["echo", "bad\x00arg"])


def test_subprocess_enforces_timeout() -> None:
    res = run_safe_subprocess(["python3", "-c", "import time; time.sleep(5)"], timeout=0.4)
    assert res.timed_out is True


def test_html_report_escapes_malicious_markup(tmp_path: Path) -> None:
    f = create_finding(
        title="<img src=x onerror=alert(1)>",
        affected_asset="<b>asset</b>",
        location="https://example.com/<svg/onload=alert(1)>",
        discovery_tool="test",
        severity=Severity.HIGH,
        description="desc <script>alert(2)</script>",
        impact="impact",
        remediation="fix",
        evidence="<script>evil()</script>",
    )
    scan = ScanRecord(
        scan_id="scan-20261222-000000-123456",
        target="example.com",
        normalized_target="example.com",
        target_type=TargetType.DOMAIN,
        profile=ScanProfile.QUICK,
        status=ScanStatus.COMPLETED,
        started_at=utc_now(),
        antxs_version="1.0.0",
        severity_counts={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0},
        total_findings=1,
        findings=[f],
    )
    out = tmp_path / "report.html"
    generate_html_report(scan, out)
    text = out.read_text(encoding="utf-8")
    assert "<script>alert(2)</script>" not in text
    assert "<img src=x onerror=alert(1)>" not in text
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in text


def test_source_tree_has_no_cloud_ai_or_telemetry_sdks() -> None:
    import ast

    src_root = Path(__file__).resolve().parents[2] / "src" / "antxs"
    forbidden_modules = {
        "openai",
        "anthropic",
        "sentry_sdk",
        "posthog",
        "mixpanel",
        "amplitude",
        "bugsnag",
    }
    forbidden_urls = (
        "api.openai.com",
        "api.anthropic.com",
        "google-analytics.com",
        "sentry.io",
        "app.posthog.com",
        "api.mixpanel.com",
    )
    for py_file in src_root.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        low = content.lower()
        for url in forbidden_urls:
            assert url not in low, f"{py_file} references forbidden external endpoint {url}"
        tree = ast.parse(content, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0].lower()
                    assert top not in forbidden_modules, f"{py_file} imports forbidden module {top}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0].lower()
                assert top not in forbidden_modules, f"{py_file} imports forbidden module {top}"
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        raise AssertionError(
                            f"{py_file}:{node.lineno} calls subprocess with shell=True!"
                        )
