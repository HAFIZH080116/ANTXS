"""Structured rotating local logging with automatic secret redaction."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

from antxs.security.permissions import ensure_private_dir, secure_file_permissions
from antxs.security.redaction import redact_text


class _PrivateRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler enforcing 0600 permissions after creation and rollover."""

    def emit(self, record: logging.LogRecord) -> None:
        super().emit(record)
        secure_file_permissions(Path(self.baseFilename))

    def doRollover(self) -> None:
        super().doRollover()
        base = Path(self.baseFilename)
        secure_file_permissions(base)
        for idx in range(1, self.backupCount + 1):
            rotated = Path(f"{base}.{idx}")
            if rotated.exists():
                secure_file_permissions(rotated)


class _RedactingJSONFormatter(logging.Formatter):
    """Formats log entries as redacted single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage(), max_length=2000),
        }
        if record.exc_info:
            payload["exception"] = redact_text(
                self.formatException(record.exc_info), max_length=2000
            )
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(log_dir: Path, level: str = "INFO") -> logging.Logger:
    """Configure ANTXS rotating local file logger with 0600 permissions."""
    logger = logging.getLogger("antxs")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.propagate = False

    if logger.handlers:
        return logger

    try:
        ensure_private_dir(log_dir)
        log_file = log_dir / "antxs.log"
        handler = _PrivateRotatingFileHandler(
            log_file,
            maxBytes=2 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        handler.setFormatter(_RedactingJSONFormatter())
        handler.setLevel(numeric_level)
        logger.addHandler(handler)
        secure_file_permissions(log_file)
    except OSError:
        # Never crash if log dir is read-only
        logger.addHandler(logging.NullHandler())

    return logger
