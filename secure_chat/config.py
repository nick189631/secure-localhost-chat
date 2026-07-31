"""Configuration values for the secure chat server."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path


PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 16_384
MAX_MESSAGE_CHARS = 1_000
MAX_MESSAGE_BYTES = 4_096
PBKDF2_ITERATIONS = 600_000
PASSWORD_SALT_BYTES = 16
PASSWORD_HASH_BYTES = 32
SESSION_TOKEN_BYTES = 32


def is_loopback_host(host: str) -> bool:
    """Return whether a bind target is explicitly local-only."""

    if host.casefold() == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Runtime configuration with security-focused defaults."""

    host: str = "127.0.0.1"
    port: int = 8443
    database_path: Path = Path("data/secure_chat.db")
    audit_log_path: Path = Path("data/security.log")
    certificate_path: Path = Path("certs/server-cert.pem")
    private_key_path: Path = Path("certs/server-key.pem")
    allow_non_loopback: bool = False
    max_connections: int = 64
    max_connections_per_ip: int = 8
    handshake_timeout_seconds: float = 5.0
    pre_auth_idle_timeout_seconds: float = 30.0
    pre_auth_absolute_timeout_seconds: float = 60.0
    max_public_requests_per_connection: int = 8
    outbound_queue_size: int = 128
    frame_timeout_seconds: float = 10.0
    max_protocol_errors: int = 3
    password_iterations: int = PBKDF2_ITERATIONS
    lockout_threshold: int = 5
    lockout_seconds: int = 30
    login_window_seconds: int = 60
    login_block_seconds: int = 30
    max_login_failures_per_key: int = 5
    max_global_login_attempts_per_minute: int = 60
    global_login_block_seconds: int = 10
    rate_limiter_max_keys: int = 2_048
    max_registrations_per_minute: int = 5
    message_window_seconds: int = 10
    message_block_seconds: int = 10
    max_messages_per_window: int = 20
    max_message_bytes_per_window: int = 32_768
    session_idle_seconds: int = 900
    session_absolute_seconds: int = 28_800

    def validate(self) -> None:
        """Fail early for unsafe or nonsensical settings."""

        if not self.allow_non_loopback and not is_loopback_host(self.host):
            raise ValueError(
                "Refusing a non-loopback bind. Use allow_non_loopback=True "
                "only after reviewing the deployment security."
            )
        if not 0 <= self.port <= 65_535:
            raise ValueError("Port must be between 0 and 65535.")
        positive_values = {
            "max_connections": self.max_connections,
            "max_connections_per_ip": self.max_connections_per_ip,
            "handshake_timeout_seconds": self.handshake_timeout_seconds,
            "pre_auth_idle_timeout_seconds": self.pre_auth_idle_timeout_seconds,
            "pre_auth_absolute_timeout_seconds": (
                self.pre_auth_absolute_timeout_seconds
            ),
            "max_public_requests_per_connection": (
                self.max_public_requests_per_connection
            ),
            "outbound_queue_size": self.outbound_queue_size,
            "frame_timeout_seconds": self.frame_timeout_seconds,
            "max_protocol_errors": self.max_protocol_errors,
            "password_iterations": self.password_iterations,
            "lockout_threshold": self.lockout_threshold,
            "lockout_seconds": self.lockout_seconds,
            "login_window_seconds": self.login_window_seconds,
            "login_block_seconds": self.login_block_seconds,
            "max_login_failures_per_key": self.max_login_failures_per_key,
            "max_global_login_attempts_per_minute": (
                self.max_global_login_attempts_per_minute
            ),
            "global_login_block_seconds": self.global_login_block_seconds,
            "rate_limiter_max_keys": self.rate_limiter_max_keys,
            "max_registrations_per_minute": self.max_registrations_per_minute,
            "message_window_seconds": self.message_window_seconds,
            "message_block_seconds": self.message_block_seconds,
            "max_messages_per_window": self.max_messages_per_window,
            "max_message_bytes_per_window": (
                self.max_message_bytes_per_window
            ),
            "session_idle_seconds": self.session_idle_seconds,
            "session_absolute_seconds": self.session_absolute_seconds,
        }
        for name, value in positive_values.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive.")
