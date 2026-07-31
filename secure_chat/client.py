"""Verified-TLS client library and interactive CLI."""

from __future__ import annotations

import argparse
import getpass
import queue
import secrets
import socket
import ssl
import threading
from pathlib import Path
from typing import Any

from .config import PROTOCOL_VERSION
from .errors import ProtocolError, ServerResponseError
from .protocol import receive_frame, send_frame


DEFAULT_EVENT_QUEUE_SIZE = 256


class ClientDisconnected(ConnectionError):
    """Raised when a request cannot complete because the connection ended."""


class ClientEventQueueOverflow(ClientDisconnected):
    """Raised when incoming events exceed the client's bounded queue."""


class SecureChatClient:
    """Thread-safe request client with one background TLS I/O owner."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8443,
        ca_file: str | Path = "certs/ca-cert.pem",
        server_hostname: str = "localhost",
        connect_timeout: float = 5.0,
        request_timeout: float = 10.0,
        event_queue_size: int = DEFAULT_EVENT_QUEUE_SIZE,
    ) -> None:
        if (
            isinstance(event_queue_size, bool)
            or not isinstance(event_queue_size, int)
            or event_queue_size <= 0
        ):
            raise ValueError("event_queue_size must be a positive integer.")
        self.host = host
        self.port = port
        self.ca_file = Path(ca_file)
        self.server_hostname = server_hostname
        self.connect_timeout = connect_timeout
        self.request_timeout = request_timeout
        self.event_queue_size = event_queue_size
        self._socket: ssl.SSLSocket | None = None
        self._io_thread: threading.Thread | None = None
        self._request_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._pending: dict[str, queue.Queue[Any]] = {}
        self._outbound: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._events: queue.Queue[dict[str, Any]] = queue.Queue(
            maxsize=event_queue_size
        )
        self._closed = threading.Event()
        self._terminal_error: BaseException | None = None
        self._token: str | None = None
        self._sequence = 0
        self.profile_data: dict[str, Any] | None = None
        self.tls_version: str | None = None
        self.tls_cipher: str | None = None
        self.peer_certificate: dict[str, Any] | None = None

    @property
    def connected(self) -> bool:
        return self._socket is not None and not self._closed.is_set()

    @property
    def authenticated(self) -> bool:
        return self._token is not None

    @property
    def queued_event_count(self) -> int:
        """Return the current bounded event backlog."""

        return self._events.qsize()

    def connect(self) -> None:
        """Connect with CA validation, hostname verification, and no fallback."""

        if self.connected:
            return
        if not self.ca_file.is_file():
            raise FileNotFoundError(
                f"CA certificate not found: {self.ca_file}. "
                "Run scripts/generate_dev_certs.py first."
            )
        context = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH,
            cafile=str(self.ca_file),
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.options |= ssl.OP_NO_COMPRESSION
        if hasattr(context, "keylog_filename"):
            # Do not inherit SSLKEYLOGFILE in this security demonstration.
            context.keylog_filename = None

        raw_socket = socket.create_connection(
            (self.host, self.port),
            timeout=self.connect_timeout,
        )
        try:
            tls_socket = context.wrap_socket(
                raw_socket,
                server_hostname=self.server_hostname,
            )
        except Exception:
            raw_socket.close()
            raise
        # A single I/O thread owns every SSL_read and SSL_write. Its short idle
        # poll lets outbound requests wake promptly without concurrent OpenSSL use.
        tls_socket.settimeout(0.05)
        self._socket = tls_socket
        self.tls_version = tls_socket.version()
        cipher = tls_socket.cipher()
        self.tls_cipher = cipher[0] if cipher else None
        self.peer_certificate = tls_socket.getpeercert()
        self._closed.clear()
        self._outbound = queue.Queue()
        self._events = queue.Queue(maxsize=self.event_queue_size)
        with self._state_lock:
            self._terminal_error = None
        self._io_thread = threading.Thread(
            target=self._io_loop,
            name="secure-chat-client-io",
            daemon=True,
        )
        self._io_thread.start()

    def _io_loop(self) -> None:
        failure: BaseException = ClientDisconnected("The server closed the connection.")
        try:
            while not self._closed.is_set():
                sock = self._socket
                if sock is None:
                    break
                while True:
                    try:
                        outbound = self._outbound.get_nowait()
                    except queue.Empty:
                        break
                    if outbound is None:
                        return
                    send_frame(sock, outbound)
                try:
                    frame = receive_frame(sock, frame_timeout_seconds=10.0)
                except ProtocolError as exc:
                    if exc.code == "IDLE_TIMEOUT":
                        continue
                    raise
                if frame is None:
                    break
                if frame.get("v") != PROTOCOL_VERSION:
                    raise ProtocolError("Server used an unsupported protocol version.")
                kind = frame.get("kind")
                if kind == "response":
                    request_id = frame.get("id")
                    if not isinstance(request_id, str):
                        raise ProtocolError("Server response lacks a request identifier.")
                    with self._state_lock:
                        response_queue = self._pending.get(request_id)
                    if response_queue is None:
                        raise ProtocolError("Server returned an unexpected response.")
                    response_queue.put(frame)
                elif kind == "event":
                    try:
                        self._events.put_nowait(frame)
                    except queue.Full as exc:
                        raise ClientEventQueueOverflow(
                            "Incoming event queue reached its configured limit; "
                            "the connection was closed to prevent unbounded "
                            "memory use."
                        ) from exc
                else:
                    raise ProtocolError("Server returned an invalid frame kind.")
        except BaseException as exc:
            failure = exc
        finally:
            with self._state_lock:
                pending = list(self._pending.values())
                self._terminal_error = failure
                sock = self._socket
                self._socket = None
            self._closed.set()
            for response_queue in pending:
                try:
                    response_queue.put_nowait(failure)
                except queue.Full:
                    pass
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

    @staticmethod
    def _raise_connection_failure(failure: BaseException | None) -> None:
        if isinstance(failure, ClientEventQueueOverflow):
            raise ClientEventQueueOverflow(str(failure)) from failure
        if failure is None:
            raise ClientDisconnected("The client is not connected.")
        raise ClientDisconnected("The connection ended.") from failure

    def _request(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        authenticated: bool,
    ) -> dict[str, Any]:
        if not self.connected or self._socket is None:
            with self._state_lock:
                failure = self._terminal_error
            self._raise_connection_failure(failure)
        with self._request_lock:
            request_id = secrets.token_urlsafe(12)
            frame: dict[str, Any] = {
                "v": PROTOCOL_VERSION,
                "kind": "request",
                "id": request_id,
                "action": action,
                "payload": payload,
            }
            if authenticated:
                if self._token is None:
                    raise ServerResponseError(
                        "AUTH_REQUIRED", "Log in before using this command."
                    )
                self._sequence += 1
                frame["token"] = self._token
                frame["seq"] = self._sequence

            response_queue: queue.Queue[Any] = queue.Queue(maxsize=1)
            with self._state_lock:
                self._pending[request_id] = response_queue
            try:
                self._outbound.put(frame)
                try:
                    response = response_queue.get(timeout=self.request_timeout)
                except queue.Empty as exc:
                    raise TimeoutError("The server did not respond in time.") from exc
            finally:
                with self._state_lock:
                    self._pending.pop(request_id, None)

            if isinstance(response, BaseException):
                self._raise_connection_failure(response)
            if not isinstance(response, dict):
                raise ProtocolError("Server returned an invalid response.")
            if not response.get("ok"):
                error = response.get("error")
                if not isinstance(error, dict):
                    raise ProtocolError("Server returned an invalid error response.")
                retry_after = error.get("retry_after")
                raise ServerResponseError(
                    str(error.get("code", "SERVER_ERROR")),
                    str(error.get("message", "The request failed.")),
                    retry_after=(
                        retry_after
                        if isinstance(retry_after, int) and not isinstance(retry_after, bool)
                        else None
                    ),
                )
            data = response.get("data")
            if not isinstance(data, dict):
                raise ProtocolError("Server returned invalid response data.")
            return data

    def register(
        self,
        username: str,
        password: str,
        display_name: str,
    ) -> dict[str, Any]:
        return self._request(
            "register",
            {
                "username": username,
                "password": password,
                "display_name": display_name,
            },
            authenticated=False,
        )["profile"]

    def login(self, username: str, password: str) -> dict[str, Any]:
        data = self._request(
            "login",
            {"username": username, "password": password},
            authenticated=False,
        )
        token = data.get("token")
        profile = data.get("profile")
        if not isinstance(token, str) or not isinstance(profile, dict):
            raise ProtocolError("Server returned an invalid login response.")
        self._token = token
        self._sequence = 0
        self.profile_data = profile
        return profile

    def get_profile(self) -> dict[str, Any]:
        return self._request("profile", {}, authenticated=True)["profile"]

    def list_users(self) -> list[dict[str, str]]:
        users = self._request("list_users", {}, authenticated=True)["users"]
        if not isinstance(users, list):
            raise ProtocolError("Server returned an invalid user list.")
        return users

    def send_message(self, message: str) -> dict[str, Any]:
        return self._request(
            "send_message",
            {"message": message},
            authenticated=True,
        )

    def ping(self) -> str:
        return str(
            self._request("ping", {}, authenticated=True)["server_time"]
        )

    def logout(self) -> None:
        try:
            self._request("logout", {}, authenticated=True)
        finally:
            self._token = None
            self._sequence = 0
            self.profile_data = None

    def next_event(self, *, timeout: float | None = None) -> dict[str, Any]:
        with self._state_lock:
            failure = self._terminal_error
        if isinstance(failure, ClientEventQueueOverflow):
            self._raise_connection_failure(failure)
        try:
            return self._events.get(timeout=timeout)
        except queue.Empty:
            with self._state_lock:
                failure = self._terminal_error
            if self._closed.is_set() and failure is not None:
                self._raise_connection_failure(failure)
            raise

    def close(self) -> None:
        self._closed.set()
        self._outbound.put(None)
        sock = self._socket
        self._socket = None
        self._token = None
        self._sequence = 0
        self.profile_data = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if (
            self._io_thread
            and self._io_thread.is_alive()
            and self._io_thread is not threading.current_thread()
        ):
            self._io_thread.join(timeout=1.0)

    def __enter__(self) -> "SecureChatClient":
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _print_help(authenticated: bool) -> None:
    if authenticated:
        print(
            "Commands: /profile, /users, /ping, /logout, /help, /quit\n"
            "Type any other single-line text to send it to all online users."
        )
    else:
        print("Commands: /register, /login, /help, /quit")


def _event_printer(client: SecureChatClient, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            event = client.next_event(timeout=0.25)
        except ClientEventQueueOverflow as exc:
            print(f"\nDisconnected: {exc}")
            return
        except ClientDisconnected:
            return
        except queue.Empty:
            continue
        if event.get("event") != "message":
            continue
        data = event.get("data", {})
        print(
            f"\n[{data.get('from_display_name', 'unknown')} "
            f"@{data.get('from_username', 'unknown')}] "
            f"{data.get('message', '')}"
        )


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Connect to the secure localhost chat server."
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ca", type=Path, default=Path("certs/ca-cert.pem"))
    parser.add_argument("--server-name", default="localhost")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    client = SecureChatClient(
        host=args.host,
        port=args.port,
        ca_file=args.ca,
        server_hostname=args.server_name,
    )
    try:
        client.connect()
    except (OSError, ssl.SSLError, FileNotFoundError) as exc:
        print(f"Secure connection failed: {exc}")
        return 2

    print(
        f"Connected using {client.tls_version} / {client.tls_cipher}. "
        "Certificate verification succeeded."
    )
    _print_help(False)
    printer_stop = threading.Event()
    printer = threading.Thread(
        target=_event_printer,
        args=(client, printer_stop),
        daemon=True,
    )
    printer.start()

    try:
        while client.connected:
            prompt = (
                f"{client.profile_data['username']}> "
                if client.authenticated and client.profile_data
                else "guest> "
            )
            line = input(prompt)
            try:
                if line == "/quit":
                    break
                if line == "/help":
                    _print_help(client.authenticated)
                elif line == "/register" and not client.authenticated:
                    username = input("Username: ")
                    display_name = input("Display name: ")
                    password = getpass.getpass("Password (15-128 characters): ")
                    confirmation = getpass.getpass("Confirm password: ")
                    if password != confirmation:
                        print("Passwords did not match.")
                        continue
                    profile = client.register(username, password, display_name)
                    print(f"Registered @{profile['username']}. You can now log in.")
                elif line == "/login" and not client.authenticated:
                    username = input("Username: ")
                    password = getpass.getpass("Password: ")
                    profile = client.login(username, password)
                    print(f"Logged in as {profile['display_name']} (@{profile['username']}).")
                    _print_help(True)
                elif line == "/logout" and client.authenticated:
                    client.logout()
                    print("Logged out.")
                    _print_help(False)
                elif line == "/profile" and client.authenticated:
                    profile = client.get_profile()
                    print(
                        f"@{profile['username']} | {profile['display_name']} | "
                        f"id={profile['user_id']} | created={profile['created_at']} | "
                        f"last_login={profile['last_login']}"
                    )
                elif line == "/users" and client.authenticated:
                    users = client.list_users()
                    print(
                        "Online: "
                        + ", ".join(
                            f"{user['display_name']} (@{user['username']})"
                            for user in users
                        )
                    )
                elif line == "/ping" and client.authenticated:
                    print(f"Server time: {client.ping()}")
                elif line.startswith("/"):
                    print("Unknown or unavailable command. Type /help.")
                elif client.authenticated:
                    receipt = client.send_message(line)
                    print(f"Sent ({receipt['message_id']}).")
                else:
                    print("Log in before sending messages.")
            except ServerResponseError as exc:
                suffix = (
                    f" Retry after {exc.retry_after}s."
                    if exc.retry_after is not None
                    else ""
                )
                print(f"{exc.code}: {exc}{suffix}")
            except (ClientDisconnected, TimeoutError, ProtocolError) as exc:
                print(f"Connection error: {exc}")
                break
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        printer_stop.set()
        client.close()
        printer.join(timeout=1.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
