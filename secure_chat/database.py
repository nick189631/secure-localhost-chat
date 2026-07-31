"""Thread-safe SQLite account and profile storage."""

from __future__ import annotations

import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .config import PBKDF2_ITERATIONS
from .errors import UsernameUnavailable, ValidationError
from .security import (
    consume_dummy_password_check,
    hash_password,
    normalize_username,
    validate_display_name,
    verify_password,
)


@dataclass(frozen=True, slots=True)
class AuthenticationResult:
    success: bool
    profile: dict[str, Any] | None = None
    locked: bool = False
    retry_after: int | None = None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def _profile(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "user_id": row["user_id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "created_at": row["created_at"],
        "last_login": row["last_login"],
    }


class UserDatabase:
    """Own a single SQLite connection protected by a reentrant lock."""

    def __init__(
        self,
        path: str | Path,
        *,
        password_iterations: int = PBKDF2_ITERATIONS,
    ) -> None:
        self.path = Path(path) if str(path) != ":memory:" else Path(":memory:")
        self.password_iterations = password_iterations
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            str(self.path),
            check_same_thread=False,
            timeout=5.0,
        )
        self._connection.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = 5000")
            self._connection.execute("PRAGMA secure_delete = ON")
            if str(self.path) != ":memory:":
                self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY NOT NULL,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE
                        CHECK(length(username) BETWEEN 3 AND 32),
                    display_name TEXT NOT NULL
                        CHECK(length(display_name) BETWEEN 1 AND 50),
                    password_algorithm TEXT NOT NULL
                        CHECK(password_algorithm = 'pbkdf2_hmac_sha256'),
                    password_iterations INTEGER NOT NULL
                        CHECK(password_iterations > 0),
                    password_salt BLOB NOT NULL
                        CHECK(length(password_salt) >= 16),
                    password_hash BLOB NOT NULL
                        CHECK(length(password_hash) = 32),
                    created_at TEXT NOT NULL,
                    last_login TEXT,
                    failed_attempts INTEGER NOT NULL DEFAULT 0
                        CHECK(failed_attempts >= 0),
                    locked_until TEXT
                )
                """
            )
            self._connection.commit()

    def register_user(
        self,
        username: object,
        password: object,
        display_name: object,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        canonical_username = normalize_username(username)
        safe_display_name = validate_display_name(display_name)
        record = hash_password(password, iterations=self.password_iterations)
        user_id = str(uuid.uuid4())
        created_at = _timestamp(_utc_now() if now is None else now)
        with self._lock:
            try:
                self._connection.execute(
                    """
                    INSERT INTO users (
                        user_id, username, display_name, password_algorithm,
                        password_iterations, password_salt, password_hash,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        canonical_username,
                        safe_display_name,
                        record.algorithm,
                        record.iterations,
                        record.salt,
                        record.digest,
                        created_at,
                    ),
                )
                self._connection.commit()
            except sqlite3.IntegrityError as exc:
                self._connection.rollback()
                raise UsernameUnavailable("That username is unavailable.") from exc
        return {
            "user_id": user_id,
            "username": canonical_username,
            "display_name": safe_display_name,
            "created_at": created_at,
            "last_login": None,
        }

    def authenticate(
        self,
        username: object,
        password: object,
        *,
        lockout_threshold: int,
        lockout_seconds: int,
        now: datetime | None = None,
    ) -> AuthenticationResult:
        current = _utc_now() if now is None else now.astimezone(UTC)
        try:
            canonical_username = normalize_username(username)
        except ValidationError:
            consume_dummy_password_check(password, self.password_iterations)
            return AuthenticationResult(False)

        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM users WHERE username = ?",
                (canonical_username,),
            ).fetchone()
            if row is not None and row["locked_until"]:
                locked_until = datetime.fromisoformat(row["locked_until"]).astimezone(UTC)
                if locked_until > current:
                    retry_after = max(
                        1, int((locked_until - current).total_seconds() + 0.999)
                    )
                    return AuthenticationResult(
                        False,
                        locked=True,
                        retry_after=retry_after,
                    )

        if row is None:
            # Keep expensive KDF work outside the database lock so one unknown-user
            # attempt cannot block unrelated profile and registration operations.
            consume_dummy_password_check(password, self.password_iterations)
            return AuthenticationResult(False)

        matches = verify_password(
            password,
            bytes(row["password_salt"]),
            bytes(row["password_hash"]),
            int(row["password_iterations"]),
        )
        with self._lock:
            # Re-read mutable lockout state after the KDF. Parallel attempts may
            # have changed the counter while this thread was hashing.
            current_row = self._connection.execute(
                "SELECT * FROM users WHERE user_id = ?",
                (row["user_id"],),
            ).fetchone()
            if current_row is None:
                return AuthenticationResult(False)
            if current_row["locked_until"]:
                locked_until = datetime.fromisoformat(
                    current_row["locked_until"]
                ).astimezone(UTC)
                if locked_until > current:
                    retry_after = max(
                        1, int((locked_until - current).total_seconds() + 0.999)
                    )
                    return AuthenticationResult(
                        False,
                        locked=True,
                        retry_after=retry_after,
                    )
            if matches:
                login_time = _timestamp(current)
                self._connection.execute(
                    """
                    UPDATE users
                    SET last_login = ?, failed_attempts = 0, locked_until = NULL
                    WHERE user_id = ?
                    """,
                    (login_time, current_row["user_id"]),
                )
                self._connection.commit()
                updated = dict(current_row)
                updated["last_login"] = login_time
                return AuthenticationResult(True, _profile(updated))

            failed_attempts = int(current_row["failed_attempts"]) + 1
            locked_until_text: str | None = None
            retry_after: int | None = None
            if failed_attempts >= lockout_threshold:
                locked_until_text = _timestamp(
                    current + timedelta(seconds=lockout_seconds)
                )
                retry_after = lockout_seconds
                failed_attempts = 0
            self._connection.execute(
                """
                UPDATE users
                SET failed_attempts = ?, locked_until = ?
                WHERE user_id = ?
                """,
                (failed_attempts, locked_until_text, current_row["user_id"]),
            )
            self._connection.commit()
            return AuthenticationResult(
                False,
                locked=locked_until_text is not None,
                retry_after=retry_after,
            )

    def get_profile(self, username: object) -> dict[str, Any] | None:
        canonical_username = normalize_username(username)
        with self._lock:
            row = self._connection.execute(
                """
                SELECT user_id, username, display_name, created_at, last_login
                FROM users WHERE username = ?
                """,
                (canonical_username,),
            ).fetchone()
            return _profile(row) if row else None

    def list_profiles(self, *, limit: int = 100) -> list[dict[str, Any]]:
        bounded_limit = max(1, min(int(limit), 100))
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT user_id, username, display_name, created_at, last_login
                FROM users ORDER BY username LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
            return [_profile(row) for row in rows]

    def integrity_check(self) -> str:
        with self._lock:
            row = self._connection.execute("PRAGMA integrity_check").fetchone()
            return str(row[0])

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def __enter__(self) -> "UserDatabase":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
