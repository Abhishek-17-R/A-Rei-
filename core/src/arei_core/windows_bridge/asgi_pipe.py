"""Authenticated Windows Named Pipe-to-ASGI server and client transport."""
from __future__ import annotations

import asyncio
import base64
import ctypes
from ctypes import wintypes
import hmac
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote, unquote

import win32api
import win32con
import win32file
import win32pipe

from .errors import (
    BridgeSecurityError,
    ClientIdentityError,
    MalformedFrameError,
    PipeAuthError,
    SessionExpiredError,
)
from .pipe_auth import (
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_MAX_SKEW_MS,
    DEFAULT_SESSION_TTL_S,
    PROTOCOL_VERSION,
    PipeSession,
    compute_client_proof,
    compute_request_mac,
    compute_response_mac,
    compute_server_proof,
    derive_session_key,
    perform_server_handshake,
    read_frame,
    write_frame,
)
from .pipe_security import create_secure_named_pipe, verify_pipe_client_identity

_LOGGER = logging.getLogger("arei_core.windows_bridge.asgi_pipe")
_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_KERNEL32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_KERNEL32.CancelIoEx.restype = wintypes.BOOL
DEFAULT_HANDSHAKE_TIMEOUT_S = 10.0


@dataclass(frozen=True)
class BridgeResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes


async def invoke_asgi_app(
    asgi_app: Any,
    session: PipeSession,
    seq: int,
    method: str,
    full_path: str,
    headers: dict[str, str],
    body: bytes,
    pipe_name: str,
) -> BridgeResponse:
    """Invoke an ASGI 3.0 application directly from an authenticated pipe request."""
    path_only, _, query_str = full_path.partition("?")
    # ASGI 3.0 semantics: path is percent-decoded UTF-8 str; raw_path & query_string are ASCII bytes.
    raw_path_bytes = quote(path_only, safe="/%:@!$&'()*+,;=-._~").encode("ascii")
    raw_query_bytes = quote(query_str, safe="=&+%/:?@!$'()*,;~-._").encode("ascii")
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()
    ]
    if body and not any(k == b"content-length" for k, _ in raw_headers):
        raw_headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "arei-pipe",
        "path": unquote(path_only),
        "raw_path": raw_path_bytes,
        "query_string": raw_query_bytes,
        "root_path": "",
        "headers": raw_headers,
        "client": (f"pid:{session.client_pid}", 0),
        "server": (pipe_name, None),
        "extensions": {
            "arei_bridge": {
                "session_id": session.session_id,
                "client_pid": session.client_pid,
                "client_sid": session.client_sid,
                "client_exe": session.client_exe,
                "seq": seq,
                "expires_at": session.expires_at,
            }
        },
    }

    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    resp_status = 500
    resp_headers: dict[str, str] = {}
    resp_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal resp_status, resp_headers
        msg_type = message["type"]
        if msg_type == "http.response.start":
            resp_status = int(message["status"])
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif msg_type == "http.response.body":
            chunk = message.get("body", b"")
            if chunk:
                resp_chunks.append(chunk)

    await asgi_app(scope, receive, send)
    return BridgeResponse(
        status_code=resp_status,
        headers=resp_headers,
        body=b"".join(resp_chunks),
    )


class NamedPipeASGIServer:
    """Multi-connection authenticated Named Pipe server forwarding requests to FastAPI/ASGI."""

    def __init__(
        self,
        asgi_app: Any,
        pipe_name: str,
        bootstrap_secret: bytes,
        allowed_executable_paths: list[str] | tuple[str, ...] | None = None,
        session_ttl_s: float = DEFAULT_SESSION_TTL_S,
        idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S,
        max_skew_ms: int = DEFAULT_MAX_SKEW_MS,
        handshake_timeout_s: float = DEFAULT_HANDSHAKE_TIMEOUT_S,
        now_fn: Callable[[], float] = time.time,
        session_revocation_check: Callable[[str], bool] | None = None,
        on_session_created: Callable[[PipeSession], None] | None = None,
    ) -> None:
        if len(bootstrap_secret) < 16:
            raise ValueError("bootstrap_secret must be at least 16 bytes.")
        self.asgi_app = asgi_app
        self.pipe_name = pipe_name
        self._bootstrap_secret = bootstrap_secret
        self._allowed_exes = tuple(allowed_executable_paths or ())
        self._session_ttl_s = session_ttl_s
        self._idle_timeout_s = idle_timeout_s
        self._max_skew_ms = max_skew_ms
        self._handshake_timeout_s = handshake_timeout_s
        self._now_fn = now_fn
        self._session_revocation_check = session_revocation_check
        self._on_session_created = on_session_created

        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._loop_thread: threading.Thread | None = None
        self._ready_event = threading.Event()
        self._startup_error: BaseException | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._first_instance_pending = True
        self._worker_threads: list[threading.Thread] = []
        self._active_handles_lock = threading.Lock()
        self._active_handles: dict[int, threading.Lock] = {}

    @property
    def active_worker_count(self) -> int:
        """Return count of currently alive worker threads (for resource monitoring/tests)."""
        return sum(1 for t in self._worker_threads if t.is_alive())

    def start(self, timeout_s: float = 5.0) -> None:
        """Start the Named Pipe server in a background thread with its own asyncio loop."""
        if self._accept_thread is not None and self._accept_thread.is_alive():
            return
        self._stop_event.clear()
        self._ready_event.clear()
        self._startup_error = None
        self._first_instance_pending = True
        self._accept_thread = threading.Thread(
            target=self._run_server_thread,
            name="arei-named-pipe-asgi",
            daemon=True,
        )
        self._accept_thread.start()
        if not self._ready_event.wait(timeout_s):
            raise TimeoutError("NamedPipeASGIServer failed to initialize in time.")
        if self._startup_error is not None:
            raise self._startup_error

    def _cancel_handle_io(self, raw_handle: int, handle_lock: threading.Lock) -> None:
        """Safely cancel pending synchronous Win32 pipe I/O while handle is still open."""
        with handle_lock:
            if raw_handle in self._active_handles:
                try:
                    _KERNEL32.CancelIoEx(wintypes.HANDLE(raw_handle), None)
                except Exception:
                    pass

    def stop(self, timeout_s: float = 3.0) -> None:
        """Signal shutdown, cancel active blocking I/O, wake ConnectNamedPipe, and join threads."""
        self._stop_event.set()
        with self._active_handles_lock:
            active_items = list(self._active_handles.items())
        for raw_h, h_lock in active_items:
            self._cancel_handle_io(raw_h, h_lock)
        try:
            # Wake blocking ConnectNamedPipe cleanly from current owner process.
            h = win32file.CreateFile(
                self.pipe_name,
                win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                0,
                None,
                win32con.OPEN_EXISTING,
                0,
                None,
            )
            win32api.CloseHandle(h)
        except Exception:
            pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=timeout_s)
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._loop_thread is not None:
            self._loop_thread.join(timeout=timeout_s)

    def _run_server_thread(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            first_pipe = create_secure_named_pipe(self.pipe_name, first_instance=True)
            self._first_instance_pending = False
        except BaseException as exc:
            self._startup_error = exc
            self._ready_event.set()
            loop.close()
            return

        def run_asgi_loop() -> None:
            asyncio.set_event_loop(loop)
            loop.run_forever()

        self._loop_thread = threading.Thread(
            target=run_asgi_loop,
            name="arei-asgi-event-loop",
            daemon=True,
        )
        self._loop_thread.start()

        self._ready_event.set()
        pending_pipe: int | None = first_pipe
        self._worker_threads = []

        try:
            while not self._stop_event.is_set():
                if pending_pipe is None:
                    pending_pipe = create_secure_named_pipe(self.pipe_name, first_instance=False)
                pipe_handle = pending_pipe
                pending_pipe = None

                try:
                    win32pipe.ConnectNamedPipe(pipe_handle, None)
                except Exception:
                    win32api.CloseHandle(pipe_handle)
                    continue

                if self._stop_event.is_set():
                    try:
                        win32pipe.DisconnectNamedPipe(pipe_handle)
                    except Exception:
                        pass
                    win32api.CloseHandle(pipe_handle)
                    break

                # Prune completed worker threads to prevent unbounded list growth.
                self._worker_threads = [w for w in self._worker_threads if w.is_alive()]
                t = threading.Thread(
                    target=self._handle_connection,
                    args=(pipe_handle, loop),
                    daemon=True,
                )
                self._worker_threads.append(t)
                t.start()
        finally:
            if pending_pipe is not None:
                try:
                    win32api.CloseHandle(pending_pipe)
                except Exception:
                    pass
            for t in self._worker_threads:
                t.join(timeout=1.0)
            self._worker_threads.clear()
            if loop.is_running():
                loop.call_soon_threadsafe(loop.stop)
            if self._loop_thread is not None:
                self._loop_thread.join(timeout=2.0)
            loop.close()

    def _handle_connection(self, pipe_handle: int, loop: asyncio.AbstractEventLoop) -> None:
        session: PipeSession | None = None
        raw_handle = int(pipe_handle)
        handle_lock = threading.Lock()
        with self._active_handles_lock:
            self._active_handles[raw_handle] = handle_lock

        hs_timer: threading.Timer | None = None
        try:
            identity = verify_pipe_client_identity(
                pipe_handle,
                allowed_executable_paths=self._allowed_exes or None,
            )
            if self._handshake_timeout_s > 0:
                hs_timer = threading.Timer(
                    self._handshake_timeout_s,
                    self._cancel_handle_io,
                    args=(raw_handle, handle_lock),
                )
                hs_timer.daemon = True
                hs_timer.start()

            try:
                session = perform_server_handshake(
                    pipe_handle,
                    self.pipe_name,
                    self._bootstrap_secret,
                    client_pid=identity.pid,
                    client_sid=identity.sid,
                    client_exe=identity.executable_path,
                    session_ttl_s=self._session_ttl_s,
                    idle_timeout_s=self._idle_timeout_s,
                    now_fn=self._now_fn,
                )
            finally:
                if hs_timer is not None:
                    hs_timer.cancel()

            if self._on_session_created is not None:
                self._on_session_created(session)

            while not self._stop_event.is_set():
                try:
                    frame = read_frame(pipe_handle)
                except EOFError:
                    break

                try:
                    if (
                        self._session_revocation_check is not None
                        and self._session_revocation_check(session.session_id)
                    ):
                        raise SessionExpiredError("Pipe session has been revoked by Core.")
                    seq, method, path, clean_headers, body_bytes = session.validate_and_advance(
                        frame,
                        now=self._now_fn(),
                        max_skew_ms=self._max_skew_ms,
                    )
                except BridgeSecurityError as sec_err:
                    write_frame(
                        pipe_handle,
                        {
                            "type": "error",
                            "error_code": type(sec_err).__name__,
                            "detail": str(sec_err),
                        },
                    )
                    break

                fut = asyncio.run_coroutine_threadsafe(
                    invoke_asgi_app(
                        self.asgi_app,
                        session,
                        seq,
                        method,
                        path,
                        clean_headers,
                        body_bytes,
                        self.pipe_name,
                    ),
                    loop,
                )
                resp = fut.result(timeout=30.0)
                body_b64 = base64.b64encode(resp.body).decode("ascii") if resp.body else ""
                resp_mac = compute_response_mac(
                    session.session_key,
                    session.session_id,
                    seq,
                    resp.status_code,
                    resp.headers,
                    body_b64,
                )
                write_frame(
                    pipe_handle,
                    {
                        "type": "response",
                        "session_id": session.session_id,
                        "seq": seq,
                        "status_code": resp.status_code,
                        "headers": resp.headers,
                        "body_b64": body_b64,
                        "mac": resp_mac,
                    },
                )
        except BridgeSecurityError as sec_err:
            _LOGGER.warning("Pipe connection rejected: %s", type(sec_err).__name__)
            try:
                write_frame(
                    pipe_handle,
                    {
                        "type": "error",
                        "error_code": type(sec_err).__name__,
                        "detail": str(sec_err),
                    },
                )
            except Exception:
                pass
        except Exception as exc:
            # Never log raw exception details/payloads that could contain sensitive data.
            _LOGGER.error("Unexpected pipe bridge error: %s", type(exc).__name__)
            try:
                write_frame(
                    pipe_handle,
                    {
                        "type": "error",
                        "error_code": "InternalBridgeError",
                        "detail": "Internal transport error.",
                    },
                )
            except Exception:
                pass
        finally:
            if hs_timer is not None:
                hs_timer.cancel()
            with handle_lock:
                with self._active_handles_lock:
                    self._active_handles.pop(raw_handle, None)
                try:
                    win32file.FlushFileBuffers(pipe_handle)
                except Exception:
                    pass
                try:
                    win32pipe.DisconnectNamedPipe(pipe_handle)
                except Exception:
                    pass
                try:
                    win32api.CloseHandle(pipe_handle)
                except Exception:
                    pass


class NamedPipeASGITransportClient:
    """Client helper performing mutual auth and signed per-request Named Pipe RPCs."""

    def __init__(self, pipe_name: str, bootstrap_secret: bytes) -> None:
        self.pipe_name = pipe_name
        self._bootstrap_secret = bootstrap_secret
        self._handle: int | None = None
        self.session_id: str | None = None
        self._session_key: bytes | None = None
        self.expires_at: float | None = None
        self._seq = 0

    def connect(self, timeout_ms: int = 3000) -> None:
        win32pipe.WaitNamedPipe(self.pipe_name, timeout_ms)
        handle = win32file.CreateFile(
            self.pipe_name,
            win32con.GENERIC_READ | win32con.GENERIC_WRITE,
            0,
            None,
            win32con.OPEN_EXISTING,
            0,
            None,
        )
        self._handle = handle
        try:
            challenge = read_frame(handle)
            if challenge.get("type") == "error":
                code = challenge.get("error_code", "")
                msg = f"{code}: {challenge.get('detail')}"
                if code == "ClientIdentityError":
                    raise ClientIdentityError(msg)
                raise PipeAuthError(msg)
            if challenge.get("type") != "challenge" or challenge.get("protocol") != PROTOCOL_VERSION:
                raise MalformedFrameError("Invalid server challenge frame.")
            server_nonce = str(challenge["server_nonce"])
            client_nonce = secrets.token_hex(32)
            import os

            client_proof = compute_client_proof(
                self._bootstrap_secret,
                self.pipe_name,
                server_nonce,
                client_nonce,
                os.getpid(),
            )
            write_frame(
                handle,
                {
                    "type": "auth_proof",
                    "client_nonce": client_nonce,
                    "client_proof": client_proof,
                },
            )
            reply = read_frame(handle)
            if reply.get("type") == "error":
                raise PipeAuthError(f"{reply.get('error_code')}: {reply.get('detail')}")
            if reply.get("type") != "auth_ok":
                raise MalformedFrameError("Expected 'auth_ok' frame.")

            session_id = str(reply["session_id"])
            server_proof = str(reply["server_proof"])
            expected_srv = compute_server_proof(
                self._bootstrap_secret,
                self.pipe_name,
                client_nonce,
                server_nonce,
                session_id,
            )
            if not hmac.compare_digest(expected_srv, server_proof):
                raise PipeAuthError("Mutual handshake failed: invalid server proof.")

            self.session_id = session_id
            self._session_key = derive_session_key(
                self._bootstrap_secret, server_nonce, client_nonce, session_id
            )
            self.expires_at = float(reply["expires_at"])
            self._seq = 0
        except Exception:
            self.close()
            raise

    def build_signed_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        seq_override: int | None = None,
        timestamp_ms_override: int | None = None,
        nonce_override: str | None = None,
    ) -> dict:
        if self._session_key is None or self.session_id is None:
            raise PipeAuthError("Client session is not authenticated.")
        if seq_override is None:
            self._seq += 1
            seq = self._seq
        else:
            seq = seq_override
        ts_ms = int(time.time() * 1000) if timestamp_ms_override is None else timestamp_ms_override
        nonce = secrets.token_hex(16) if nonce_override is None else nonce_override
        clean_headers = headers or {}
        body_b64 = base64.b64encode(body).decode("ascii") if body else ""
        mac = compute_request_mac(
            self._session_key,
            self.session_id,
            seq,
            ts_ms,
            nonce,
            method,
            path,
            clean_headers,
            body_b64,
        )
        return {
            "type": "request",
            "session_id": self.session_id,
            "seq": seq,
            "timestamp_ms": ts_ms,
            "nonce": nonce,
            "method": method.upper(),
            "path": path,
            "headers": clean_headers,
            "body_b64": body_b64,
            "mac": mac,
        }

    def send_raw_frame(self, frame: dict) -> dict:
        if self._handle is None:
            raise PipeAuthError("Pipe not connected.")
        write_frame(self._handle, frame)
        return read_frame(self._handle)

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> BridgeResponse:
        frame = self.build_signed_request(method, path, headers=headers, body=body)
        resp = self.send_raw_frame(frame)
        if resp.get("type") == "error":
            raise PipeAuthError(f"{resp.get('error_code')}: {resp.get('detail')}")
        if resp.get("type") != "response":
            raise MalformedFrameError("Expected 'response' frame.")
        if self._session_key is None or self.session_id is None:
            raise PipeAuthError("Session closed.")

        resp_body_b64 = str(resp.get("body_b64", ""))
        resp_headers = dict(resp.get("headers", {}))
        status_code = int(resp["status_code"])
        seq = int(resp["seq"])
        expected_mac = compute_response_mac(
            self._session_key,
            self.session_id,
            seq,
            status_code,
            resp_headers,
            resp_body_b64,
        )
        if not hmac.compare_digest(expected_mac, str(resp.get("mac", ""))):
            raise PipeAuthError("Response MAC verification failed.")

        raw_body = base64.b64decode(resp_body_b64.encode("ascii")) if resp_body_b64 else b""
        return BridgeResponse(status_code=status_code, headers=resp_headers, body=raw_body)

    def close(self) -> None:
        if self._handle is not None:
            try:
                win32api.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None
