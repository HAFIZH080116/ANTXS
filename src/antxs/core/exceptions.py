"""User-friendly, structured exception hierarchy for ANTXS."""

from __future__ import annotations


class ANTXSError(Exception):
    """Base exception for all ANTXS errors with a clear user hint."""

    exit_code: int = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class ConfigurationError(ANTXSError):
    """Raised when configuration is invalid or unreadable."""

    exit_code = 2


class ScopeError(ANTXSError):
    """Raised when a target is invalid, unauthorized, or outside scope."""

    exit_code = 3


class AuthorizationRequiredError(ScopeError):
    """Raised when a deep scan or sensitive operation lacks explicit authorization."""

    exit_code = 4


class PrivacyViolationError(ANTXSError):
    """Raised when an operation attempts to access sensitive/blocked files."""

    exit_code = 5


class ToolExecutionError(ANTXSError):
    """Raised when an external security tool fails unexpectedly."""

    exit_code = 6


class DatabaseError(ANTXSError):
    """Raised when local SQLite storage operations fail."""

    exit_code = 7


class ReportError(ANTXSError):
    """Raised when report generation fails."""

    exit_code = 8


class ScanCancelledError(ANTXSError):
    """Raised when a running scan is cancelled by the user."""

    exit_code = 130
