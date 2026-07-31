"""Strict length-prefixed JSON framing for the chat protocol."""

from __future__ import annotations

import json
import socket
import struct
import time
from typing import Any

from .config import MAX_FRAME_BYTES
from .errors import ProtocolError


_HEADER = struct.Struct("!I")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise ProtocolError("JSON object contains a duplicate key.")
        output[key] = value
    return output


def _reject_non_finite(value: str) -> None:
    raise ProtocolError(f"Unsupported JSON numeric value: {value}.")


def encode_frame(message: dict[str, Any]) -> bytes:
    """Serialize one protocol object into a bounded framed byte string."""

    if not isinstance(message, dict):
        raise ProtocolError("Protocol messages must be JSON objects.")
    try:
        payload = json.dumps(
            message,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ProtocolError("Protocol message cannot be encoded.") from exc
    if not 1 <= len(payload) <= MAX_FRAME_BYTES:
        raise ProtocolError("Protocol frame exceeds the allowed size.", "FRAME_TOO_LARGE")
    return _HEADER.pack(len(payload)) + payload


def send_frame(sock: socket.socket, message: dict[str, Any]) -> None:
    """Send one complete frame. Callers serialize concurrent socket writes."""

    sock.sendall(encode_frame(message))


def _recv_remaining(
    sock: socket.socket,
    initial: bytes,
    target_size: int,
    deadline: float,
) -> bytes:
    chunks = bytearray(initial)
    original_timeout = sock.gettimeout()
    try:
        while len(chunks) < target_size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProtocolError("Timed out while receiving a frame.", "FRAME_TIMEOUT")
            # Once a frame begins, enforce one total frame deadline rather than
            # repeatedly inheriting a shorter idle-poll timeout.
            sock.settimeout(remaining)
            try:
                piece = sock.recv(target_size - len(chunks))
            except socket.timeout as exc:
                raise ProtocolError(
                    "Timed out while receiving a frame.", "FRAME_TIMEOUT"
                ) from exc
            if not piece:
                raise ProtocolError("Connection ended in the middle of a frame.")
            chunks.extend(piece)
    finally:
        sock.settimeout(original_timeout)
    return bytes(chunks)


def receive_frame(
    sock: socket.socket,
    *,
    frame_timeout_seconds: float = 10.0,
) -> dict[str, Any] | None:
    """Receive and strictly parse one frame, or return None for clean EOF."""

    try:
        first_header_bytes = sock.recv(_HEADER.size)
    except socket.timeout as exc:
        raise ProtocolError("Connection was idle for too long.", "IDLE_TIMEOUT") from exc
    if not first_header_bytes:
        return None

    deadline = time.monotonic() + frame_timeout_seconds
    header = _recv_remaining(sock, first_header_bytes, _HEADER.size, deadline)
    (payload_size,) = _HEADER.unpack(header)
    if not 1 <= payload_size <= MAX_FRAME_BYTES:
        raise ProtocolError("Invalid protocol frame length.", "FRAME_TOO_LARGE")

    payload = _recv_remaining(sock, b"", payload_size, deadline)
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ProtocolError("Protocol payload is not valid UTF-8.") from exc
    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except ProtocolError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ProtocolError("Protocol payload is not valid JSON.") from exc
    if not isinstance(decoded, dict):
        raise ProtocolError("Protocol payload must be a JSON object.")
    return decoded
