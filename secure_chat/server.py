"""TLS-only concurrent server for the secure localhost chat application."""

from __future__ import annotations

import argparse
import queue
import secrets
import socket
import sqlite3
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .audit import AuditLogger
from .config import PROTOCOL_VERSION, ServerConfig
from .database import UserDatabase
from .errors import (
    ProtocolError,
    SessionError,
    UsernameUnavailable,
    ValidationError,
)
from .protocol import receive_frame, send_frame
from .rate_limit import SlidingWindowLimiter, WeightedSlidingWindowLimiter
from .security import (
    normalize_username,
    validate_display_name,
    validate_message,
)
from .sessions import Session, SessionManager


_REQUEST_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
_PUBLIC_ACTIONS = frozenset({"register", "login"})
_AUTHENTICATED_ACTIONS = frozenset(
    {"profile", "list_users", "send_message", "ping", "logout"}
)
_ALL_ACTIONS = _PUBLIC_ACTIONS | _AUTHENTICATED_ACTIONS


def _utc_timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _success(request_id: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "v": PROTOCOL_VERSION,
        "kind": "response",
        "id": request_id,
        "ok": True,
        "data": data or {},
    }


def _error(
    request_id: str,
    code: str,
    message: str,
    *,
    retry_after: int | None = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if retry_after is not None:
        error["retry_after"] = retry_after
    return {
        "v": PROTOCOL_VERSION,
        "kind": "response",
        "id": request_id,
        "ok": False,
        "error": error,
    }


@dataclass(slots=True)
class ClientConnection:
    connection_id: str
    socket: ssl.SSLSocket
    address: tuple[Any, ...]
    outbound: queue.Queue[dict[str, Any]]
    close_lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    connected_at: float = field(default_factory=time.monotonic)
    pre_auth_started_at: float = field(default_factory=time.monotonic)
    last_request_at: float = field(default_factory=time.monotonic)
    public_request_count: int = 0

    @property
    def source_ip(self) -> str:
        return str(self.address[0])

    def send(self, message: dict[str, Any]) -> None:
        if self.closed:
            raise OSError("Connection is closed.")
        try:
            self.outbound.put_nowait(message)
        except queue.Full as exc:
            raise OSError("Client outbound queue is full.") from exc

    def flush_outbound(self) -> None:
        """Write queued frames from the connection's sole TLS I/O owner."""

        while not self.closed:
            try:
                message = self.outbound.get_nowait()
            except queue.Empty:
                return
            send_frame(self.socket, message)

    def reset_pre_auth_window(self) -> None:
        current = time.monotonic()
        self.pre_auth_started_at = current
        self.last_request_at = current
        self.public_request_count = 0

    def close(self) -> None:
        with self.close_lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.socket.close()
            except OSError:
                pass


class ChatServer:
    """A bounded, TLS-protected, multi-client chat server."""

    def __init__(self, config: ServerConfig) -> None:
        config.validate()
        self.config = config
        self._tls_context = self._create_tls_context()
        self.database = UserDatabase(
            config.database_path,
            password_iterations=config.password_iterations,
        )
        self.audit = AuditLogger(config.audit_log_path)
        self.sessions = SessionManager(
            idle_seconds=config.session_idle_seconds,
            absolute_seconds=config.session_absolute_seconds,
        )
        self._login_limiter = SlidingWindowLimiter(
            max_events=config.max_login_failures_per_key,
            window_seconds=config.login_window_seconds,
            block_seconds=config.login_block_seconds,
            max_keys=config.rate_limiter_max_keys,
        )
        self._global_login_limiter = SlidingWindowLimiter(
            max_events=config.max_global_login_attempts_per_minute,
            window_seconds=60,
            block_seconds=config.global_login_block_seconds,
            max_keys=1,
        )
        self._registration_limiter = SlidingWindowLimiter(
            max_events=config.max_registrations_per_minute,
            window_seconds=60,
            block_seconds=60,
            max_keys=config.rate_limiter_max_keys,
        )
        self._message_limiter = WeightedSlidingWindowLimiter(
            max_events=config.max_messages_per_window,
            max_cost=config.max_message_bytes_per_window,
            window_seconds=config.message_window_seconds,
            block_seconds=config.message_block_seconds,
            max_keys=config.rate_limiter_max_keys,
        )
        self._listener: socket.socket | None = None
        self._server_thread: threading.Thread | None = None
        self._handler_threads: set[threading.Thread] = set()
        self._connections: dict[str, ClientConnection] = {}
        self._active_by_ip: dict[str, int] = {}
        self._connections_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._startup_error: BaseException | None = None
        self._closed = False
        self.bound_port = 0

    def _create_tls_context(self) -> ssl.SSLContext:
        certificate = Path(self.config.certificate_path)
        private_key = Path(self.config.private_key_path)
        if not certificate.is_file() or not private_key.is_file():
            raise FileNotFoundError(
                "TLS certificate or private key is missing. "
                "Run scripts/generate_dev_certs.py first."
            )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.options |= ssl.OP_NO_COMPRESSION
        if hasattr(context, "keylog_filename"):
            context.keylog_filename = None
        context.load_cert_chain(str(certificate), str(private_key))
        return context

    @property
    def is_running(self) -> bool:
        return (
            self._server_thread is not None
            and self._server_thread.is_alive()
            and not self._stop_event.is_set()
        )

    def start(self, *, timeout: float = 5.0) -> None:
        """Start the accept loop in a background thread and wait until ready."""

        if self._server_thread and self._server_thread.is_alive():
            return
        self._server_thread = threading.Thread(
            target=self.serve_forever,
            name="secure-chat-server",
            daemon=True,
        )
        self._server_thread.start()
        if not self._ready_event.wait(timeout):
            raise TimeoutError("Server did not become ready in time.")
        if self._startup_error:
            raise RuntimeError("Server failed to start.") from self._startup_error

    def serve_forever(self) -> None:
        """Run the bounded accept loop until stop() is called."""

        try:
            family = socket.AF_INET6 if ":" in self.config.host else socket.AF_INET
            listener = socket.socket(family, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.config.host, self.config.port))
            listener.listen(min(self.config.max_connections, 128))
            listener.settimeout(0.5)
            self._listener = listener
            self.bound_port = int(listener.getsockname()[1])
            self.audit.record(
                "server_start",
                "success",
                source_ip=self.config.host,
                port=self.bound_port,
                tls_minimum="TLSv1.2",
            )
            self._ready_event.set()

            while not self._stop_event.is_set():
                try:
                    raw_socket, address = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    raise
                source_ip = str(address[0])
                if not self._reserve_connection(source_ip):
                    raw_socket.close()
                    self.audit.record(
                        "connection_rejected",
                        "blocked",
                        source_ip=source_ip,
                        reason="connection_limit",
                    )
                    continue
                handler = threading.Thread(
                    target=self._handle_raw_connection,
                    args=(raw_socket, address),
                    name=f"secure-chat-client-{secrets.token_hex(4)}",
                    daemon=True,
                )
                with self._connections_lock:
                    self._handler_threads.add(handler)
                handler.start()
        except BaseException as exc:
            self._startup_error = exc
            self._ready_event.set()
            if not self._stop_event.is_set():
                self.audit.record(
                    "server_runtime_error",
                    "failure",
                    reason="accept_loop_failure",
                )
        finally:
            self._ready_event.set()
            if self._listener:
                try:
                    self._listener.close()
                except OSError:
                    pass

    def _reserve_connection(self, source_ip: str) -> bool:
        with self._connections_lock:
            active_total = sum(self._active_by_ip.values())
            active_for_ip = self._active_by_ip.get(source_ip, 0)
            if (
                active_total >= self.config.max_connections
                or active_for_ip >= self.config.max_connections_per_ip
            ):
                return False
            self._active_by_ip[source_ip] = active_for_ip + 1
            return True

    def _release_connection(self, source_ip: str) -> None:
        with self._connections_lock:
            remaining = self._active_by_ip.get(source_ip, 1) - 1
            if remaining <= 0:
                self._active_by_ip.pop(source_ip, None)
            else:
                self._active_by_ip[source_ip] = remaining

    def _handle_raw_connection(
        self,
        raw_socket: socket.socket,
        address: tuple[Any, ...],
    ) -> None:
        source_ip = str(address[0])
        connection: ClientConnection | None = None
        current_thread = threading.current_thread()
        try:
            raw_socket.settimeout(self.config.handshake_timeout_seconds)
            try:
                tls_socket = self._tls_context.wrap_socket(raw_socket, server_side=True)
            except (ssl.SSLError, OSError):
                self.audit.record(
                    "tls_handshake",
                    "failure",
                    source_ip=source_ip,
                    reason="handshake_rejected",
                )
                try:
                    raw_socket.close()
                except OSError:
                    pass
                return

            # The handler thread is the only TLS reader/writer for this socket.
            # A short poll permits queued broadcasts without cross-thread SSL use.
            tls_socket.settimeout(0.05)
            connection = ClientConnection(
                connection_id=secrets.token_hex(16),
                socket=tls_socket,
                address=address,
                outbound=queue.Queue(maxsize=self.config.outbound_queue_size),
            )
            with self._connections_lock:
                self._connections[connection.connection_id] = connection
            self.audit.record(
                "tls_handshake",
                "success",
                connection_id=connection.connection_id,
                source_ip=source_ip,
                tls_version=tls_socket.version(),
                cipher=tls_socket.cipher()[0] if tls_socket.cipher() else "unknown",
            )
            self._serve_connection(connection)
        finally:
            if connection is not None:
                session = self.sessions.destroy(connection.connection_id)
                if session:
                    self.audit.record(
                        "session_end",
                        "success",
                        connection_id=connection.connection_id,
                        user_id=session.user_id,
                        username=session.username,
                        source_ip=source_ip,
                        reason="disconnect",
                        session_fingerprint=session.token_fingerprint,
                    )
                with self._connections_lock:
                    self._connections.pop(connection.connection_id, None)
                connection.close()
            self._release_connection(source_ip)
            with self._connections_lock:
                self._handler_threads.discard(current_thread)

    def _serve_connection(self, connection: ClientConnection) -> None:
        protocol_errors = 0
        while not self._stop_event.is_set() and not connection.closed:
            try:
                connection.flush_outbound()
            except (OSError, ssl.SSLError, ProtocolError):
                break

            current = time.monotonic()
            expired_session = self.sessions.expire(
                connection.connection_id,
                now=current,
            )
            if expired_session is not None:
                self.audit.record(
                    "session_end",
                    "success",
                    connection_id=connection.connection_id,
                    user_id=expired_session.user_id,
                    username=expired_session.username,
                    source_ip=connection.source_ip,
                    reason="expired",
                    session_fingerprint=expired_session.token_fingerprint,
                )
                break
            if self.sessions.get(connection.connection_id) is None:
                if (
                    current - connection.last_request_at
                    >= self.config.pre_auth_idle_timeout_seconds
                    or current - connection.pre_auth_started_at
                    >= self.config.pre_auth_absolute_timeout_seconds
                ):
                    self.audit.record(
                        "connection_closed",
                        "success",
                        connection_id=connection.connection_id,
                        source_ip=connection.source_ip,
                        reason="pre_auth_timeout",
                    )
                    break
            try:
                request = receive_frame(
                    connection.socket,
                    frame_timeout_seconds=self.config.frame_timeout_seconds,
                )
            except ProtocolError as exc:
                if exc.code == "IDLE_TIMEOUT":
                    continue
                self.audit.record(
                    "protocol_rejected",
                    "failure",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason=exc.code,
                )
                break
            except (ssl.SSLError, OSError):
                break
            if request is None:
                break
            connection.last_request_at = time.monotonic()
            if self.sessions.get(connection.connection_id) is None:
                connection.public_request_count += 1
                if (
                    connection.public_request_count
                    > self.config.max_public_requests_per_connection
                ):
                    request_id = request.get("id")
                    safe_id = request_id if isinstance(request_id, str) else "invalid"
                    try:
                        send_frame(
                            connection.socket,
                            _error(
                                safe_id,
                                "RATE_LIMITED",
                                "Too many public requests on this connection.",
                            ),
                        )
                    except (OSError, ssl.SSLError, ProtocolError):
                        pass
                    self.audit.record(
                        "connection_closed",
                        "blocked",
                        connection_id=connection.connection_id,
                        source_ip=connection.source_ip,
                        reason="public_request_budget",
                    )
                    break

            request_id = request.get("id")
            safe_request_id = request_id if isinstance(request_id, str) else "invalid"
            try:
                response, event = self._dispatch(connection, request)
            except ProtocolError as exc:
                protocol_errors += 1
                self.audit.record(
                    "protocol_rejected",
                    "failure",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason=exc.code,
                )
                response = _error(safe_request_id, exc.code, "Invalid request.")
                event = None
            except ValidationError as exc:
                self.audit.record(
                    "input_validation",
                    "failure",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason=exc.code,
                )
                response = _error(safe_request_id, exc.code, str(exc))
                event = None
            except SessionError as exc:
                session = self.sessions.get(connection.connection_id)
                self.audit.record(
                    "authorization",
                    "failure",
                    connection_id=connection.connection_id,
                    user_id=session.user_id if session else None,
                    source_ip=connection.source_ip,
                    reason=exc.code,
                )
                response = _error(safe_request_id, exc.code, str(exc))
                event = None
            except UsernameUnavailable:
                response = _error(
                    safe_request_id,
                    "USERNAME_UNAVAILABLE",
                    "That username is unavailable.",
                )
                event = None
            except sqlite3.Error:
                self.audit.record(
                    "database_operation",
                    "failure",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason="database_unavailable",
                )
                response = _error(
                    safe_request_id,
                    "SERVER_BUSY",
                    "The server is temporarily unavailable.",
                )
                event = None
            except Exception:
                self.audit.record(
                    "request_processing",
                    "failure",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason="internal_error",
                )
                response = _error(
                    safe_request_id,
                    "SERVER_ERROR",
                    "The request could not be completed.",
                )
                event = None

            try:
                connection.send(response)
            except (OSError, ssl.SSLError, ProtocolError):
                break
            if event is not None:
                self._broadcast_message(event)
            try:
                connection.flush_outbound()
            except (OSError, ssl.SSLError, ProtocolError):
                break
            response_error = response.get("error")
            response_code = (
                response_error.get("code")
                if isinstance(response_error, dict)
                else None
            )
            if response_code == "RATE_LIMITED":
                break
            if response_code == "SESSION_EXPIRED" and (
                self.sessions.get(connection.connection_id) is None
            ):
                break
            if protocol_errors >= self.config.max_protocol_errors:
                break

    def _validate_request(
        self,
        request: dict[str, Any],
    ) -> tuple[str, str, dict[str, Any], object, object]:
        version = request.get("v")
        if type(version) is not int or version != PROTOCOL_VERSION:
            raise ProtocolError("Unsupported protocol version.", "BAD_VERSION")
        if request.get("kind") != "request":
            raise ProtocolError("Expected a request object.")

        request_id = request.get("id")
        if (
            not isinstance(request_id, str)
            or not 8 <= len(request_id) <= 64
            or any(character not in _REQUEST_ID_CHARS for character in request_id)
        ):
            raise ProtocolError("Invalid request identifier.")

        action = request.get("action")
        if not isinstance(action, str) or action not in _ALL_ACTIONS:
            raise ProtocolError("Unknown request action.", "UNKNOWN_ACTION")
        payload = request.get("payload")
        if not isinstance(payload, dict):
            raise ProtocolError("Request payload must be an object.")

        base_keys = {"v", "kind", "id", "action", "payload"}
        if action in _AUTHENTICATED_ACTIONS:
            expected_keys = base_keys | {"token", "seq"}
        else:
            expected_keys = base_keys
        if set(request) != expected_keys:
            raise ProtocolError("Request fields do not match the action schema.")

        expected_payload_keys: dict[str, set[str]] = {
            "register": {"username", "password", "display_name"},
            "login": {"username", "password"},
            "profile": set(),
            "list_users": set(),
            "send_message": {"message"},
            "ping": set(),
            "logout": set(),
        }
        if set(payload) != expected_payload_keys[action]:
            raise ProtocolError("Payload fields do not match the action schema.")
        return (
            request_id,
            action,
            payload,
            request.get("token"),
            request.get("seq"),
        )

    def _dispatch(
        self,
        connection: ClientConnection,
        request: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        request_id, action, payload, token, sequence = self._validate_request(request)

        if action == "register":
            retry_after = self._registration_limiter.retry_after(connection.source_ip)
            if retry_after:
                return (
                    _error(
                        request_id,
                        "RATE_LIMITED",
                        "Too many registration attempts. Try again later.",
                        retry_after=retry_after,
                    ),
                    None,
                )
            self._registration_limiter.record(connection.source_ip)
            username = normalize_username(payload["username"])
            display_name = validate_display_name(payload["display_name"])
            try:
                profile = self.database.register_user(
                    username,
                    payload["password"],
                    display_name,
                )
            except UsernameUnavailable:
                self.audit.record(
                    "account_registration",
                    "failure",
                    connection_id=connection.connection_id,
                    username=username,
                    source_ip=connection.source_ip,
                    reason="username_unavailable",
                )
                raise
            self.audit.record(
                "account_registration",
                "success",
                connection_id=connection.connection_id,
                user_id=profile["user_id"],
                username=profile["username"],
                source_ip=connection.source_ip,
            )
            return _success(request_id, {"profile": profile}), None

        if action == "login":
            if self.sessions.get(connection.connection_id):
                return (
                    _error(
                        request_id,
                        "ALREADY_AUTHENTICATED",
                        "Log out before starting another session.",
                    ),
                    None,
                )
            global_retry = self._global_login_limiter.retry_after("all_logins")
            if not global_retry:
                global_retry = self._global_login_limiter.record("all_logins")
            if global_retry:
                self.audit.record(
                    "login",
                    "blocked",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason="global_rate_limit",
                )
                return (
                    _error(
                        request_id,
                        "RATE_LIMITED",
                        "Too many login attempts. Try again later.",
                        retry_after=global_retry,
                    ),
                    None,
                )
            submitted_username = payload["username"]
            try:
                limiter_username = normalize_username(submitted_username)
            except ValidationError:
                limiter_username = "<invalid>"
            limiter_key = (connection.source_ip, limiter_username)
            retry_after = self._login_limiter.retry_after(limiter_key)
            if retry_after:
                self.audit.record(
                    "login",
                    "blocked",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason="connection_rate_limit",
                )
                return (
                    _error(
                        request_id,
                        "RATE_LIMITED",
                        "Too many login attempts. Try again later.",
                        retry_after=retry_after,
                    ),
                    None,
                )
            result = self.database.authenticate(
                submitted_username,
                payload["password"],
                lockout_threshold=self.config.lockout_threshold,
                lockout_seconds=self.config.lockout_seconds,
            )
            if not result.success or result.profile is None:
                local_retry = self._login_limiter.record(limiter_key)
                effective_retry = result.retry_after or local_retry or None
                self.audit.record(
                    "login",
                    "blocked" if effective_retry else "failure",
                    connection_id=connection.connection_id,
                    source_ip=connection.source_ip,
                    reason="invalid_credentials_or_lockout",
                    retry_after=effective_retry,
                )
                return (
                    _error(
                        request_id,
                        "RATE_LIMITED" if effective_retry else "AUTH_FAILED",
                        (
                            "Too many login attempts. Try again later."
                            if effective_retry
                            else "Invalid username or password."
                        ),
                        retry_after=effective_retry,
                    ),
                    None,
                )

            self._login_limiter.clear(limiter_key)
            raw_token, session = self.sessions.create(
                connection.connection_id,
                result.profile,
            )
            self.audit.record(
                "login",
                "success",
                connection_id=connection.connection_id,
                user_id=session.user_id,
                username=session.username,
                source_ip=connection.source_ip,
                session_fingerprint=session.token_fingerprint,
            )
            return (
                _success(
                    request_id,
                    {
                        "token": raw_token,
                        "profile": result.profile,
                        "session": {
                            "next_sequence": 1,
                            "idle_timeout_seconds": self.config.session_idle_seconds,
                            "absolute_timeout_seconds": (
                                self.config.session_absolute_seconds
                            ),
                        },
                    },
                ),
                None,
            )

        session = self.sessions.validate(
            connection.connection_id,
            token,
            sequence,
        )
        if action == "profile":
            profile = self.database.get_profile(session.username)
            if profile is None:
                raise SessionError("INVALID_SESSION", "The session is invalid.")
            return _success(request_id, {"profile": profile}), None

        if action == "list_users":
            active: dict[str, dict[str, str]] = {}
            for online_session in self.sessions.snapshot():
                active[online_session.username] = {
                    "username": online_session.username,
                    "display_name": online_session.display_name,
                }
            users = [active[key] for key in sorted(active)]
            return _success(request_id, {"users": users}), None

        if action == "ping":
            return _success(request_id, {"server_time": _utc_timestamp()}), None

        if action == "send_message":
            message = validate_message(payload["message"])
            message_bytes = len(message.encode("utf-8"))
            retry_after = self._message_limiter.record(
                session.user_id,
                cost=message_bytes,
            )
            if retry_after:
                self.audit.record(
                    "message_rate_limit",
                    "blocked",
                    connection_id=connection.connection_id,
                    user_id=session.user_id,
                    username=session.username,
                    source_ip=connection.source_ip,
                    reason="count_or_byte_budget",
                    retry_after=retry_after,
                    message_length=message_bytes,
                )
                return (
                    _error(
                        request_id,
                        "RATE_LIMITED",
                        "Too many messages. Try again later.",
                        retry_after=retry_after,
                    ),
                    None,
                )
            message_id = secrets.token_hex(16)
            sent_at = _utc_timestamp()
            event = {
                "v": PROTOCOL_VERSION,
                "kind": "event",
                "event": "message",
                "data": {
                    "message_id": message_id,
                    "from_username": session.username,
                    "from_display_name": session.display_name,
                    "sent_at": sent_at,
                    "message": message,
                },
            }
            response = _success(
                request_id,
                {
                    "message_id": message_id,
                    "sent_at": sent_at,
                },
            )
            return response, event

        if action == "logout":
            ended = self.sessions.destroy(connection.connection_id)
            connection.reset_pre_auth_window()
            self.audit.record(
                "logout",
                "success",
                connection_id=connection.connection_id,
                user_id=session.user_id,
                username=session.username,
                source_ip=connection.source_ip,
                session_fingerprint=(
                    ended.token_fingerprint if ended else session.token_fingerprint
                ),
            )
            return _success(request_id, {"logged_out": True}), None

        raise ProtocolError("Unknown request action.", "UNKNOWN_ACTION")

    def _broadcast_message(self, event: dict[str, Any]) -> None:
        data = event["data"]
        delivered = 0
        failed_connection_ids: list[str] = []
        for session in self.sessions.snapshot():
            with self._connections_lock:
                connection = self._connections.get(session.connection_id)
            if connection is None or connection.closed:
                continue
            try:
                connection.send(event)
                delivered += 1
            except (OSError, ssl.SSLError, ProtocolError):
                connection.close()
                failed_connection_ids.append(session.connection_id)
        for connection_id in failed_connection_ids:
            self.sessions.destroy(connection_id)
        self.audit.record(
            "message_delivery",
            "success",
            user_id=None,
            username=str(data["from_username"]),
            message_id=str(data["message_id"]),
            message_length=len(str(data["message"])),
            recipient_count=delivered,
        )

    def stop(self, *, timeout: float = 5.0) -> None:
        """Stop all sockets, join workers, and flush persistent state."""

        if self._closed:
            return
        self._stop_event.set()
        if self._listener:
            try:
                self._listener.close()
            except OSError:
                pass
        with self._connections_lock:
            connections = list(self._connections.values())
        for connection in connections:
            connection.close()
        if (
            self._server_thread
            and self._server_thread.is_alive()
            and self._server_thread is not threading.current_thread()
        ):
            self._server_thread.join(timeout)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._connections_lock:
                threads = [
                    thread for thread in self._handler_threads if thread.is_alive()
                ]
            if not threads:
                break
            for thread in threads:
                thread.join(min(0.1, max(0.0, deadline - time.monotonic())))
        self.audit.record("server_stop", "success", source_ip=self.config.host)
        self.audit.flush()
        self.database.close()
        self.audit.close()
        self._closed = True

    def __enter__(self) -> "ChatServer":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the TLS-only secure localhost chat server."
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--database", type=Path, default=Path("data/secure_chat.db"))
    parser.add_argument("--log", type=Path, default=Path("data/security.log"))
    parser.add_argument(
        "--cert", type=Path, default=Path("certs/server-cert.pem")
    )
    parser.add_argument(
        "--key", type=Path, default=Path("certs/server-key.pem")
    )
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Explicitly allow binding beyond localhost.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    config = ServerConfig(
        host=args.host,
        port=args.port,
        database_path=args.database,
        audit_log_path=args.log,
        certificate_path=args.cert,
        private_key_path=args.key,
        allow_non_loopback=args.allow_non_loopback,
    )
    try:
        server = ChatServer(config)
    except (ValueError, FileNotFoundError, ssl.SSLError) as exc:
        print(f"Server configuration error: {exc}")
        return 2
    try:
        server.start()
        print(
            f"Secure chat server listening on "
            f"{config.host}:{server.bound_port} (TLS only)."
        )
        print("Press Ctrl+C to stop.")
        while server.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
