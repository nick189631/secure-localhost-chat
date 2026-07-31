"""Connection-bound, expiring, replay-resistant session management."""

from __future__ import annotations

import hmac
import threading
import time
from dataclasses import dataclass, fields
from typing import Any

from .errors import SessionError
from .security import (
    generate_session_token,
    session_token_digest,
    token_fingerprint,
)


@dataclass(slots=True)
class Session:
    connection_id: str
    user_id: str
    username: str
    display_name: str
    token_digest: bytes
    token_fingerprint: str
    created_at: float
    last_activity: float
    last_sequence: int = 0


class SessionManager:
    """Keep raw tokens off the server and bind each session to one connection."""

    def __init__(self, *, idle_seconds: float, absolute_seconds: float) -> None:
        self._idle_seconds = float(idle_seconds)
        self._absolute_seconds = float(absolute_seconds)
        self._sessions: dict[str, Session] = {}
        self._lock = threading.RLock()

    def create(
        self,
        connection_id: str,
        profile: dict[str, Any],
        *,
        now: float | None = None,
    ) -> tuple[str, Session]:
        current = time.monotonic() if now is None else now
        raw_token = generate_session_token()
        digest = session_token_digest(raw_token)
        session = Session(
            connection_id=connection_id,
            user_id=str(profile["user_id"]),
            username=str(profile["username"]),
            display_name=str(profile["display_name"]),
            token_digest=digest,
            token_fingerprint=token_fingerprint(digest),
            created_at=current,
            last_activity=current,
        )
        with self._lock:
            self._sessions[connection_id] = session
        return raw_token, session

    def _expired(self, session: Session, current: float) -> bool:
        return (
            current - session.last_activity >= self._idle_seconds
            or current - session.created_at >= self._absolute_seconds
        )

    def validate(
        self,
        connection_id: str,
        token: object,
        sequence: object,
        *,
        now: float | None = None,
    ) -> Session:
        current = time.monotonic() if now is None else now
        with self._lock:
            session = self._sessions.get(connection_id)
            if session is None:
                raise SessionError("AUTH_REQUIRED", "Authentication is required.")
            if self._expired(session, current):
                self._sessions.pop(connection_id, None)
                raise SessionError("SESSION_EXPIRED", "The session has expired.")
            if not isinstance(token, str) or not 20 <= len(token) <= 256:
                raise SessionError("INVALID_SESSION", "The session is invalid.")
            try:
                supplied_digest = session_token_digest(token)
            except (UnicodeError, UnicodeEncodeError):
                raise SessionError("INVALID_SESSION", "The session is invalid.") from None
            if not hmac.compare_digest(supplied_digest, session.token_digest):
                raise SessionError("INVALID_SESSION", "The session is invalid.")
            if isinstance(sequence, bool) or not isinstance(sequence, int):
                raise SessionError("BAD_SEQUENCE", "Invalid request sequence.")
            expected = session.last_sequence + 1
            if sequence != expected:
                code = "REPLAY_DETECTED" if sequence <= session.last_sequence else "BAD_SEQUENCE"
                raise SessionError(code, "Invalid request sequence.")
            session.last_sequence = sequence
            session.last_activity = current
            return session

    def destroy(self, connection_id: str) -> Session | None:
        with self._lock:
            return self._sessions.pop(connection_id, None)

    def expire(
        self,
        connection_id: str,
        *,
        now: float | None = None,
    ) -> Session | None:
        """Remove and return an expired session for one connection."""

        current = time.monotonic() if now is None else now
        with self._lock:
            session = self._sessions.get(connection_id)
            if session is not None and self._expired(session, current):
                return self._sessions.pop(connection_id)
            return None

    def get(self, connection_id: str) -> Session | None:
        with self._lock:
            return self._sessions.get(connection_id)

    def snapshot(self, *, now: float | None = None) -> list[Session]:
        current = time.monotonic() if now is None else now
        with self._lock:
            expired = [
                connection_id
                for connection_id, session in self._sessions.items()
                if self._expired(session, current)
            ]
            for connection_id in expired:
                self._sessions.pop(connection_id, None)
            return list(self._sessions.values())

    def raw_token_present(self, token: str) -> bool:
        """Test support: prove the raw token is not retained server-side."""

        with self._lock:
            for session in self._sessions.values():
                for session_field in fields(session):
                    value = getattr(session, session_field.name)
                    if isinstance(value, str) and hmac.compare_digest(value, token):
                        return True
                    if isinstance(value, bytes) and hmac.compare_digest(
                        value,
                        token.encode("utf-8"),
                    ):
                        return True
            return False
