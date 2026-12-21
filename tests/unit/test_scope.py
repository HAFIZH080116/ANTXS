"""Unit tests for ScopeManager and strict target validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from antxs.core.exceptions import PrivacyViolationError, ScopeError
from antxs.core.models import ScopeDefinition, TargetType
from antxs.security.scope import ScopeManager, load_scope_file


def test_classify_and_validate_domain() -> None:
    mgr = ScopeManager()
    res = mgr.validate_target("EXAMPLE.COM")
    assert res.target_type == TargetType.DOMAIN
    assert res.normalized == "example.com"
    assert res.host == "example.com"


def test_classify_url_and_strip_fragment() -> None:
    mgr = ScopeManager()
    res = mgr.validate_target("https://example.com:443/api/v1?a=1#frag")
    assert res.target_type == TargetType.URL
    assert res.normalized == "https://example.com/api/v1?a=1"
    assert res.port == 443


def test_reject_shell_metacharacters_and_flags() -> None:
    mgr = ScopeManager()
    for bad in (
        "example.com; id",
        "example.com && whoami",
        "$(id).com",
        "--exec=sh",
        "ftp://example.com",
        "https://user:pass@example.com",
    ):
        with pytest.raises(ScopeError):
            mgr.validate_target(bad)


def test_block_internal_and_metadata_ips() -> None:
    mgr = ScopeManager()
    for internal in (
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.5",
        "http://localhost:8000",
        "169.254.169.254",
    ):
        with pytest.raises(ScopeError):
            mgr.validate_target(internal)

    # Even with allow_internal=True, cloud metadata MUST stay blocked
    with pytest.raises(ScopeError):
        mgr.validate_target("169.254.169.254", allow_internal=True)

    # Authorized internal loopback works when explicitly allowed
    res = mgr.validate_target("http://127.0.0.1:8080/health", allow_internal=True)
    assert res.is_internal is True
    assert res.port == 8080


def test_allowlist_and_excluded_hosts() -> None:
    scope = ScopeDefinition(
        allowed_domains=["example.org"],
        excluded_hosts=["admin.example.org"],
    )
    mgr = ScopeManager(scope)
    assert mgr.validate_target("api.example.org").host == "api.example.org"
    with pytest.raises(ScopeError):
        mgr.validate_target("admin.example.org")
    with pytest.raises(ScopeError):
        mgr.validate_target("evil.org")


def test_redirect_scope_lock() -> None:
    mgr = ScopeManager()
    origin = mgr.validate_target("https://example.com/")
    ok, _ = mgr.is_redirect_in_scope(origin, "https://example.com/login")
    assert ok is True
    out, reason = mgr.is_redirect_in_scope(origin, "https://other.org/phish")
    assert out is False
    assert "keluar scope" in reason
    meta, _ = mgr.is_redirect_in_scope(origin, "http://169.254.169.254/latest/meta-data/")
    assert meta is False


def test_reject_sensitive_local_target_and_scope_file(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("SAMPLE=1\n", encoding="utf-8")
    mgr = ScopeManager()
    with pytest.raises(PrivacyViolationError):
        mgr.validate_target(str(env_file))
    with pytest.raises(PrivacyViolationError):
        load_scope_file(env_file)


def test_load_yaml_scope_file(tmp_path: Path) -> None:
    sf = tmp_path / "scope.yaml"
    sf.write_text(
        "allowed_domains:\n  - staging.example.org\nauthorization_granted: true\n", encoding="utf-8"
    )
    loaded = load_scope_file(sf)
    assert loaded.allowed_domains == ["staging.example.org"]
    assert loaded.authorization_granted is True
