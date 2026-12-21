"""Unit tests for privacy blocklist and automatic evidence/log redaction."""

from __future__ import annotations

from pathlib import Path

from antxs.security.privacy import is_sensitive_filename, is_sensitive_path
from antxs.security.redaction import REDACTED, redact_headers, redact_mapping, redact_text


def test_sensitive_filename_policy() -> None:
    for sensitive in (
        ".env",
        ".env.local",
        ".env.production",
        "server.pem",
        "priv.key",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        "secrets.json",
    ):
        assert is_sensitive_filename(sensitive) is True, sensitive
    assert is_sensitive_filename(".env.example") is False
    assert is_sensitive_filename("app.py") is False
    assert is_sensitive_path(Path("/home/user/.ssh/config")) is True


def test_redaction_masks_tokens_passwords_cookies_and_keys() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart12345"
    sample = (
        f"Authorization: Bearer supersecretvalue123\n"
        f"password='MyRealPassword99!'\n"
        f"Set-Cookie: sessionid=abc123secret; HttpOnly; Secure\n"
        f"token={fake_jwt}\n"
        f"https://alice:hunter2@example.com/api\n"
    )
    redacted = redact_text(sample)
    assert "supersecretvalue123" not in redacted
    assert "MyRealPassword99!" not in redacted
    assert "abc123secret" not in redacted
    assert "signaturepart12345" not in redacted
    assert "hunter2" not in redacted
    assert REDACTED in redacted


def test_redact_headers_preserves_cookie_attributes() -> None:
    headers = {
        "Authorization": "Bearer topsecret",
        "Set-Cookie": "sid=verysecretval; HttpOnly; Secure; SameSite=Lax",
        "Content-Type": "text/html",
    }
    cleaned = redact_headers(headers)
    assert cleaned["Authorization"] == REDACTED
    assert "verysecretval" not in cleaned["Set-Cookie"]
    assert "HttpOnly" in cleaned["Set-Cookie"]
    assert cleaned["Content-Type"] == "text/html"


def test_redact_mapping_recursive() -> None:
    data = {"user": "demo", "nested": {"api_key": "1234567890", "note": "password=abcdef1234"}}
    out = redact_mapping(data)
    assert out["user"] == "demo"
    assert out["nested"]["api_key"] == REDACTED
    assert "abcdef1234" not in out["nested"]["note"]
