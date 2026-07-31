"""Structured, rotating security audit logging with secret redaction."""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any


_SENSITIVE_KEY_PARTS = (
    "password",
    "token",
    "salt",
    "hash",
    "private_key",
    "message_body",
    "raw_frame",
)


def _safe_value(key: str, value: Any) -> Any:
    lowered = key.casefold()
    if any(part in lowered for part in _SENSITIVE_KEY_PARTS):
        return "<redacted>"
    if isinstance(value, dict):
        return {
            str(nested_key): _safe_value(str(nested_key), nested_value)
            for nested_key, nested_value in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_safe_value("", item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return f"<{type(value).__name__}>"


def _safe_details(details: dict[str, Any]) -> dict[str, Any]:
    return {key: _safe_value(key, value) for key, value in details.items()}


class _JsonAuditFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = getattr(record, "audit_payload", None)
        if not isinstance(payload, dict):
            payload = {
                "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "event": "internal_log",
                "outcome": "unknown",
            }
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


class AuditLogger:
    """Write one sanitized JSON object per security event."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes: int = 1_000_000,
        backup_count: int = 3,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._logger = logging.getLogger(f"secure_chat.audit.{uuid.uuid4().hex}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        handler = RotatingFileHandler(
            self.path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        handler.setFormatter(_JsonAuditFormatter())
        self._logger.addHandler(handler)
        self._handler = handler
        self._lock = threading.Lock()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def record(
        self,
        event: str,
        outcome: str,
        *,
        connection_id: str | None = None,
        user_id: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        reason: str | None = None,
        **details: Any,
    ) -> None:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "event": event,
            "outcome": outcome,
        }
        optional = {
            "connection_id": connection_id,
            "user_id": user_id,
            "username": username,
            "source_ip": source_ip,
            "reason": reason,
        }
        payload.update({key: value for key, value in optional.items() if value is not None})
        if details:
            payload["details"] = _safe_details(details)
        with self._lock:
            self._logger.info("", extra={"audit_payload": payload})

    def flush(self) -> None:
        with self._lock:
            self._handler.flush()

    def close(self) -> None:
        with self._lock:
            self._handler.flush()
            self._handler.close()
            self._logger.removeHandler(self._handler)
