"""Password, token, and text-validation security helpers."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata
from dataclasses import dataclass

from .config import (
    MAX_MESSAGE_BYTES,
    MAX_MESSAGE_CHARS,
    PASSWORD_HASH_BYTES,
    PASSWORD_SALT_BYTES,
    PBKDF2_ITERATIONS,
    SESSION_TOKEN_BYTES,
)
from .errors import ValidationError


USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,32}$", re.ASCII)
MIN_PASSWORD_CHARS = 15
MAX_PASSWORD_CHARS = 128
MAX_PASSWORD_BYTES = 1_024
MAX_DISPLAY_NAME_CHARS = 50


@dataclass(frozen=True, slots=True)
class PasswordRecord:
    """The non-reversible values stored for password verification."""

    salt: bytes
    digest: bytes
    iterations: int
    algorithm: str = "pbkdf2_hmac_sha256"


def normalize_username(value: object) -> str:
    """Validate and canonicalize a username."""

    if not isinstance(value, str):
        raise ValidationError("Username must be text.")
    if not USERNAME_PATTERN.fullmatch(value):
        raise ValidationError(
            "Username must be 3-32 characters using letters, numbers, or underscore."
        )
    return value.casefold()


def _contains_unsafe_text(value: str) -> bool:
    return any(unicodedata.category(character).startswith("C") for character in value)


def validate_display_name(value: object) -> str:
    """Validate a terminal-safe display name without silently trimming it."""

    if not isinstance(value, str):
        raise ValidationError("Display name must be text.")
    if value != value.strip():
        raise ValidationError("Display name cannot start or end with whitespace.")
    if not 1 <= len(value) <= MAX_DISPLAY_NAME_CHARS:
        raise ValidationError(
            f"Display name must be 1-{MAX_DISPLAY_NAME_CHARS} characters."
        )
    if _contains_unsafe_text(value):
        raise ValidationError("Display name contains unsupported control characters.")
    return unicodedata.normalize("NFC", value)


def normalize_password(value: object) -> str:
    """Validate a password and apply consistent Unicode NFC normalization."""

    if not isinstance(value, str):
        raise ValidationError("Password must be text.")
    normalized = unicodedata.normalize("NFC", value)
    if not MIN_PASSWORD_CHARS <= len(normalized) <= MAX_PASSWORD_CHARS:
        raise ValidationError(
            f"Password must be {MIN_PASSWORD_CHARS}-{MAX_PASSWORD_CHARS} characters."
        )
    encoded = normalized.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValidationError("Password is too large when encoded.")
    if "\x00" in normalized:
        raise ValidationError("Password contains an unsupported NUL character.")
    return normalized


def validate_message(value: object) -> str:
    """Validate a bounded, terminal-safe, single-line chat message."""

    if not isinstance(value, str):
        raise ValidationError("Message must be text.")
    if value != value.strip():
        raise ValidationError("Message cannot start or end with whitespace.")
    normalized = unicodedata.normalize("NFC", value)
    if not 1 <= len(normalized) <= MAX_MESSAGE_CHARS:
        raise ValidationError(
            f"Message must be 1-{MAX_MESSAGE_CHARS} characters."
        )
    if len(normalized.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise ValidationError("Message is too large when encoded.")
    if _contains_unsafe_text(normalized):
        raise ValidationError("Message contains unsupported control characters.")
    return normalized


def hash_password(
    password: object,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    salt: bytes | None = None,
) -> PasswordRecord:
    """Create a salted PBKDF2-HMAC-SHA256 password verifier."""

    normalized = normalize_password(password)
    if iterations <= 0:
        raise ValueError("Password iterations must be positive.")
    actual_salt = salt if salt is not None else secrets.token_bytes(PASSWORD_SALT_BYTES)
    if len(actual_salt) < 16:
        raise ValueError("Password salts must contain at least 16 bytes.")
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        normalized.encode("utf-8"),
        actual_salt,
        iterations,
        dklen=PASSWORD_HASH_BYTES,
    )
    return PasswordRecord(actual_salt, digest, iterations)


def verify_password(
    password: object,
    salt: bytes,
    expected_digest: bytes,
    iterations: int,
) -> bool:
    """Verify a password using a constant-time digest comparison."""

    validation_succeeded = True
    try:
        normalized = normalize_password(password)
    except ValidationError:
        # A full PBKDF2 calculation still occurs to reduce timing differences.
        validation_succeeded = False
        normalized = "invalid-password-placeholder"
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        normalized.encode("utf-8"),
        salt,
        iterations,
        dklen=len(expected_digest),
    )
    digest_matches = hmac.compare_digest(candidate, expected_digest)
    return validation_succeeded and digest_matches


_DUMMY_SALT = bytes.fromhex("f7a94ff0c62f8730c847f6f590af1d54")
_DUMMY_PASSWORD = "not-a-real-user-password"
_DUMMY_CACHE: dict[int, bytes] = {}


def consume_dummy_password_check(password: object, iterations: int) -> None:
    """Spend comparable work when a login references an unknown account."""

    expected = _DUMMY_CACHE.get(iterations)
    if expected is None:
        expected = hashlib.pbkdf2_hmac(
            "sha256",
            _DUMMY_PASSWORD.encode("utf-8"),
            _DUMMY_SALT,
            iterations,
            dklen=PASSWORD_HASH_BYTES,
        )
        _DUMMY_CACHE[iterations] = expected
    verify_password(password, _DUMMY_SALT, expected, iterations)


def generate_session_token() -> str:
    """Return a high-entropy opaque session token."""

    return secrets.token_urlsafe(SESSION_TOKEN_BYTES)


def session_token_digest(token: str) -> bytes:
    """Derive the server-side digest stored for a raw session token."""

    return hashlib.sha256(token.encode("ascii", errors="strict")).digest()


def token_fingerprint(digest: bytes) -> str:
    """Return a short non-secret correlation value for audit events."""

    return digest.hex()[:12]
