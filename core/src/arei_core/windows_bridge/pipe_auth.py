"""Mutual challenge-response, replay protection, session expiry, and per-request MAC."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from collections import deque
from dataclasses import dataclass, field

import pywintypes
import win32file

from .errors import (
    MalformedFrameError,
    PipeAuthError,
    ReplayDetectedError,
    SessionExpiredError,
)

PROTOCOL_VERSION = "arei-pipe-v1"
MAX_FRAME_BYTES = 1_048_576  # 1 MiB ceiling against malformed/oversized frames
DEFAULT_SESSION_TTL_S = 3600.0
DEFAULT_IDLE_TIMEOUT_S = 900.0
DEFAULT_MAX_SKEW_MS = 30_000


def _hmac_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _hmac_raw(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def canonical_headers_json(headers: dict[str, str]) -> str:
    normalized = sorted((str(k).lower(), str(v)) for k, v in headers.items())
    return json.dumps(normalized, separators=(",", ":"), ensure_ascii=True)


def compute_client_proof(
    bootstrap_secret: bytes,
    pipe_name: str,
    server_nonce: str,
    client_nonce: str,
    client_pid: int,
) -> str:
    msg = f"arei-pipe-client-v1|{pipe_name}|{server_nonce}|{client_nonce}|{client_pid}"
    return _hmac_hex(bootstrap_secret, msg)


def compute_server_proof(
    bootstrap_secret: bytes,
    pipe_name: str,
    client_nonce: str,
    server_nonce: str,
    session_id: str,
) -> str:
    msg = f"arei-pipe-server-v1|{pipe_name}|{client_nonce}|{server_nonce}|{session_id}"
    return _hmac_hex(bootstrap_secret, msg)


def derive_session_key(
    bootstrap_secret: bytes,
    server_nonce: str,
    client_nonce: str,
    session_id: str,
) -> bytes:
    msg = f"arei-pipe-session-key-v1|{server_nonce}|{client_nonce}|{session_id}"
    return _hmac_raw(bootstrap_secret, msg)


def compute_request_mac(
    session_key: bytes,
    session_id: str,
    seq: int,
    timestamp_ms: int,
    nonce: str,
    method: str,
    path: str,
    headers: dict[str, str],
    body_b64: str,
) -> str:
    msg = (
        f"arei-req-v1|{session_id}|{seq}|{timestamp_ms}|{nonce}|"
        f"{method.upper()}|{path}|{canonical_headers_json(headers)}|{body_b64}"
    )
    return _hmac_hex(session_key, msg)


def compute_response_mac(
    session_key: bytes,
    session_id: str,
    seq: int,
    status_code: int,
    headers: dict[str, str],
    body_b64: str,
) -> str:
    msg = (
        f"arei-resp-v1|{session_id}|{seq}|{status_code}|"
        f"{canonical_headers_json(headers)}|{body_b64}"
    )
    return _hmac_hex(session_key, msg)


@dataclass
class PipeSession:
    """Server-side authenticated Named Pipe session state."""

    session_id: str
    session_key: bytes
    client_pid: int
    client_sid: str
    client_exe: str
    created_at: float
    expires_at: float
    idle_timeout_s: float
    last_activity: float
    last_seq: int = 0
    seen_nonces: deque[str] = field(default_factory=lambda: deque(maxlen=512))

    def validate_and_advance(
        self,
        frame: dict,
        now: float | None = None,
        max_skew_ms: int = DEFAULT_MAX_SKEW_MS,
    ) -> tuple[int, str, str, dict[str, str], bytes]:
        """Validate session expiry, replay rules, and per-request MAC."""
        if not isinstance(frame, dict) or frame.get("type") != "request":
            raise MalformedFrameError("Expected 'request' frame.")

        req_session_id = frame.get("session_id")
        if not isinstance(req_session_id, str) or not hmac.compare_digest(req_session_id, self.session_id):
            raise PipeAuthError("Invalid or mismatched session_id.")

        now_s = time.time() if now is None else now
        if now_s > self.expires_at:
            raise SessionExpiredError("Pipe session has expired.")
        if (now_s - self.last_activity) > self.idle_timeout_s:
            raise SessionExpiredError("Pipe session timed out due to inactivity.")

        seq = frame.get("seq")
        ts_ms = frame.get("timestamp_ms")
        nonce = frame.get("nonce")
        method = frame.get("method")
        path = frame.get("path")
        headers = frame.get("headers")
        body_b64 = frame.get("body_b64", "")
        mac = frame.get("mac")

        if (
            isinstance(seq, bool)
            or not isinstance(seq, int)
            or seq <= 0
            or isinstance(ts_ms, bool)
            or not isinstance(ts_ms, int)
            or not isinstance(nonce, str)
            or len(nonce) < 16
            or not isinstance(method, str)
            or not method
            or not isinstance(path, str)
            or not path.startswith("/")
            or not isinstance(headers, dict)
            or not isinstance(body_b64, str)
            or not isinstance(mac, str)
        ):
            raise MalformedFrameError("Malformed request frame fields.")

        # Validate headers map strings cleanly
        clean_headers: dict[str, str] = {}
        for k, v in headers.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise MalformedFrameError("Header keys and values must be strings.")
            clean_headers[k] = v

        # Verify base64 body before MAC so malformed payloads fail cleanly
        try:
            body_bytes = base64.b64decode(body_b64.encode("ascii"), validate=True) if body_b64 else b""
        except Exception as exc:
            raise MalformedFrameError("Invalid base64 request body.") from exc

        # Replay checks: timestamp skew, monotonic sequence, and nonce uniqueness
        now_ms = int(now_s * 1000)
        if abs(now_ms - ts_ms) > max_skew_ms:
            raise ReplayDetectedError("Request timestamp outside allowed clock skew window.")
        if seq <= self.last_seq:
            raise ReplayDetectedError("Non-monotonic or replayed sequence number.")
        if nonce in self.seen_nonces:
            raise ReplayDetectedError("Duplicate request nonce detected.")

        expected_mac = compute_request_mac(
            self.session_key,
            self.session_id,
            seq,
            ts_ms,
            nonce,
            method,
            path,
            clean_headers,
            body_b64,
        )
        if not hmac.compare_digest(expected_mac, mac):
            raise PipeAuthError("Per-request MAC verification failed.")

        self.last_seq = seq
        self.seen_nonces.append(nonce)
        self.last_activity = now_s
        return seq, method.upper(), path, clean_headers, body_bytes


def _read_exact(handle: int, n_bytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n_bytes
    while remaining > 0:
        try:
            hr, data = win32file.ReadFile(handle, remaining)
        except pywintypes.error as exc:
            # ERROR_BROKEN_PIPE (109), ERROR_PIPE_NOT_CONNECTED (233), ERROR_NO_DATA (232)
            if exc.winerror in (109, 232, 233):
                raise EOFError("Named Pipe closed by peer.") from exc
            # ERROR_OPERATION_ABORTED (995) when CancelIoEx aborts stalled/shutdown read
            if exc.winerror == 995:
                raise PipeAuthError("Named Pipe read aborted or timed out.") from exc
            raise MalformedFrameError(f"Pipe ReadFile failed (win32={exc.winerror}).") from exc
        if hr != 0 and hr != 234:  # ERROR_MORE_DATA = 234
            raise MalformedFrameError(f"Pipe ReadFile failed (hr={hr}).")
        if not data:
            raise EOFError("Named Pipe closed by peer.")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def read_frame(handle: int, max_bytes: int = MAX_FRAME_BYTES) -> dict:
    """Read one length-prefixed JSON frame from a Windows Named Pipe handle."""
    header = _read_exact(handle, 4)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > max_bytes:
        raise MalformedFrameError(f"Invalid frame length: {length}.")
    payload = _read_exact(handle, length)
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise MalformedFrameError("Frame payload is not valid UTF-8 JSON.") from exc
    if not isinstance(parsed, dict):
        raise MalformedFrameError("Frame JSON root must be an object.")
    return parsed


def write_frame(handle: int, obj: dict, max_bytes: int = MAX_FRAME_BYTES) -> None:
    """Write one length-prefixed JSON frame to a Windows Named Pipe handle."""
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(raw) == 0 or len(raw) > max_bytes:
        raise MalformedFrameError(f"Outbound frame size out of bounds: {len(raw)}.")
    framed = struct.pack(">I", len(raw)) + raw
    win32file.WriteFile(handle, framed)


def perform_server_handshake(
    handle: int,
    pipe_name: str,
    bootstrap_secret: bytes,
    client_pid: int,
    client_sid: str,
    client_exe: str,
    session_ttl_s: float = DEFAULT_SESSION_TTL_S,
    idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S,
    now_fn=time.time,
) -> PipeSession:
    """Execute mutual challenge-response handshake on server side."""
    server_nonce = secrets.token_hex(32)
    write_frame(
        handle,
        {
            "type": "challenge",
            "protocol": PROTOCOL_VERSION,
            "server_nonce": server_nonce,
            "server_pid": os.getpid(),
        },
    )
    resp = read_frame(handle)
    if resp.get("type") != "auth_proof":
        raise MalformedFrameError("Expected 'auth_proof' handshake response.")

    client_nonce = resp.get("client_nonce")
    client_proof = resp.get("client_proof")
    if (
        not isinstance(client_nonce, str)
        or len(client_nonce) < 32
        or not isinstance(client_proof, str)
    ):
        raise MalformedFrameError("Malformed handshake auth_proof fields.")

    expected_client_proof = compute_client_proof(
        bootstrap_secret, pipe_name, server_nonce, client_nonce, client_pid
    )
    if not hmac.compare_digest(expected_client_proof, client_proof):
        raise PipeAuthError("Mutual handshake failed: invalid client proof.")

    now = float(now_fn())
    session_id = secrets.token_hex(16)
    session_key = derive_session_key(bootstrap_secret, server_nonce, client_nonce, session_id)
    server_proof = compute_server_proof(
        bootstrap_secret, pipe_name, client_nonce, server_nonce, session_id
    )
    session = PipeSession(
        session_id=session_id,
        session_key=session_key,
        client_pid=client_pid,
        client_sid=client_sid,
        client_exe=client_exe,
        created_at=now,
        expires_at=now + session_ttl_s,
        idle_timeout_s=idle_timeout_s,
        last_activity=now,
    )
    write_frame(
        handle,
        {
            "type": "auth_ok",
            "session_id": session_id,
            "expires_at": session.expires_at,
            "server_proof": server_proof,
        },
    )
    return session
