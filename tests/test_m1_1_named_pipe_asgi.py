"""M1.1 security tests for Owner-SID Named Pipe, mutual auth, replay, expiry, and ASGI."""
from __future__ import annotations

import json
import os
import secrets
import struct
import sys
import threading
import time

import pytest
from fastapi import FastAPI, Request
import win32api
import win32con
import win32file
import win32pipe

from arei_core.windows_bridge import (
    MAX_FRAME_BYTES,
    ClientIdentityError,
    NamedPipeASGIServer,
    NamedPipeASGITransportClient,
    PipeAuthError,
    PipeSecurityError,
    create_secure_named_pipe,
    default_pipe_name,
    get_owner_sid_string,
    inspect_handle_dacl_sids,
)
from arei_core.windows_bridge.bridge_probe_app import create_bridge_probe_app
from arei_core.windows_bridge.pipe_auth import read_frame, write_frame


def _unique_test_pipe() -> str:
    return rf"\\.\pipe\arei-test-{get_owner_sid_string()}-{secrets.token_hex(6)}"


class MutableClock:
    def __init__(self, initial: float = 1_750_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now


def test_owner_sid_pipe_dacl_and_path_validation() -> None:
    assert default_pipe_name().startswith(rf"\\.\pipe\arei-core-{get_owner_sid_string()}")

    with pytest.raises(PipeSecurityError):
        create_secure_named_pipe(r"\\remote-host\pipe\evil")

    pipe_name = _unique_test_pipe()
    handle = create_secure_named_pipe(pipe_name, first_instance=True)
    try:
        sids = inspect_handle_dacl_sids(handle)
        assert sids == [get_owner_sid_string()]
        # Everyone (S-1-1-0) and Users (S-1-5-32-545) must NEVER be present
        assert "S-1-1-0" not in sids
        assert "S-1-5-32-545" not in sids
    finally:
        win32api.CloseHandle(handle)


def test_named_pipe_asgi_happy_path_and_process_identity() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    allowed = [sys.executable, getattr(sys, "_base_executable", sys.executable)]
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
        allowed_executable_paths=allowed,
    )
    server.start()
    client = NamedPipeASGITransportClient(pipe_name, secret)
    try:
        client.connect()

        r1 = client.request("GET", "/v1/bridge/health")
        assert r1.status_code == 200
        assert json.loads(r1.body) == {"status": "ok", "milestone": "M1.1"}

        r2 = client.request("GET", "/v1/bridge/session")
        assert r2.status_code == 200
        payload = json.loads(r2.body)
        assert payload["authenticated"] is True
        assert payload["bridge"]["client_pid"] == os.getpid()
        assert payload["bridge"]["client_sid"] == get_owner_sid_string()
        expected_real_exe = os.path.normcase(os.path.realpath(getattr(sys, "_base_executable", sys.executable)))
        assert os.path.normcase(os.path.realpath(payload["bridge"]["client_exe"])) == expected_real_exe

        r3 = client.request(
            "POST",
            "/v1/bridge/echo",
            headers={"content-type": "application/json"},
            body=json.dumps({"message": "hello-pipe-asgi"}).encode("utf-8"),
        )
        assert r3.status_code == 200
        echo = json.loads(r3.body)
        assert echo["echo"] == "hello-pipe-asgi"
        assert echo["seq"] == 3
    finally:
        client.close()
        server.stop()


def test_unauthorized_secret_and_disallowed_executable_rejected() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    allowed = [sys.executable, getattr(sys, "_base_executable", sys.executable)]
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
        allowed_executable_paths=allowed,
    )
    server.start()
    bad_client = NamedPipeASGITransportClient(pipe_name, secrets.token_bytes(32))
    try:
        with pytest.raises(PipeAuthError, match="invalid client proof"):
            bad_client.connect()
    finally:
        bad_client.close()
        server.stop()

    # Now reject client whose executable path is not in allowlist (verified via GetNamedPipeClientProcessId)
    pipe_name2 = _unique_test_pipe()
    server2 = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name2,
        bootstrap_secret=secret,
        allowed_executable_paths=[r"C:\Projects\A-Rei\nonexistent-trusted-ui.exe"],
    )
    server2.start()
    disallowed_client = NamedPipeASGITransportClient(pipe_name2, secret)
    try:
        with pytest.raises(ClientIdentityError, match="ClientIdentityError"):
            disallowed_client.connect()
    finally:
        disallowed_client.close()
        server2.stop()


def test_mutual_auth_client_rejects_rogue_server_proof() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    rogue_handle = create_secure_named_pipe(pipe_name, first_instance=True)

    def rogue_server() -> None:
        try:
            win32pipe.ConnectNamedPipe(rogue_handle, None)
            write_frame(
                rogue_handle,
                {
                    "type": "challenge",
                    "protocol": "arei-pipe-v1",
                    "server_nonce": secrets.token_hex(32),
                    "server_pid": os.getpid(),
                },
            )
            _ = read_frame(rogue_handle)
            write_frame(
                rogue_handle,
                {
                    "type": "auth_ok",
                    "session_id": secrets.token_hex(16),
                    "expires_at": 9_999_999_999.0,
                    "server_proof": "0" * 64,
                },
            )
        finally:
            win32api.CloseHandle(rogue_handle)

    t = threading.Thread(target=rogue_server, daemon=True)
    t.start()
    client = NamedPipeASGITransportClient(pipe_name, secret)
    try:
        with pytest.raises(PipeAuthError, match="invalid server proof"):
            client.connect()
    finally:
        client.close()
        t.join(timeout=2.0)


def test_replay_protection_tampered_mac_and_stale_timestamp() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    clock = MutableClock()
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
        now_fn=clock,
    )
    server.start()
    try:
        # 1. Exact replay of captured frame rejected
        c1 = NamedPipeASGITransportClient(pipe_name, secret)
        c1.connect()
        try:
            ts_ms = int(clock.now * 1000)
            frame = c1.build_signed_request("GET", "/v1/bridge/health", timestamp_ms_override=ts_ms)
            ok = c1.send_raw_frame(frame)
            assert ok["type"] == "response" and ok["status_code"] == 200

            replay = c1.send_raw_frame(frame)
            assert replay["type"] == "error"
            assert replay["error_code"] == "ReplayDetectedError"
        finally:
            c1.close()

        # 2. Duplicate nonce with higher seq rejected
        c2 = NamedPipeASGITransportClient(pipe_name, secret)
        c2.connect()
        try:
            ts_ms = int(clock.now * 1000)
            fixed_nonce = secrets.token_hex(16)
            f1 = c2.build_signed_request(
                "GET", "/v1/bridge/health", timestamp_ms_override=ts_ms, nonce_override=fixed_nonce
            )
            assert c2.send_raw_frame(f1)["type"] == "response"
            f2 = c2.build_signed_request(
                "GET", "/v1/bridge/health", timestamp_ms_override=ts_ms, nonce_override=fixed_nonce
            )
            err = c2.send_raw_frame(f2)
            assert err["type"] == "error" and err["error_code"] == "ReplayDetectedError"
        finally:
            c2.close()

        # 3. Stale timestamp rejected
        c3 = NamedPipeASGITransportClient(pipe_name, secret)
        c3.connect()
        try:
            stale_ts = int((clock.now - 120.0) * 1000)
            stale_frame = c3.build_signed_request("GET", "/v1/bridge/health", timestamp_ms_override=stale_ts)
            err = c3.send_raw_frame(stale_frame)
            assert err["type"] == "error" and err["error_code"] == "ReplayDetectedError"
        finally:
            c3.close()

        # 4. Tampered MAC / wrong session_id rejected
        c4 = NamedPipeASGITransportClient(pipe_name, secret)
        c4.connect()
        try:
            ts_ms = int(clock.now * 1000)
            tampered = c4.build_signed_request("GET", "/v1/bridge/health", timestamp_ms_override=ts_ms)
            tampered["path"] = "/v1/bridge/session"
            err = c4.send_raw_frame(tampered)
            assert err["type"] == "error" and err["error_code"] == "PipeAuthError"
        finally:
            c4.close()
    finally:
        server.stop()


def test_session_expiry_and_idle_timeout() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    clock = MutableClock()
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
        session_ttl_s=10.0,
        idle_timeout_s=4.0,
        now_fn=clock,
    )
    server.start()
    try:
        # Idle timeout check (advance 5s > 4s idle_timeout)
        c1 = NamedPipeASGITransportClient(pipe_name, secret)
        c1.connect()
        try:
            clock.now += 5.0
            f = c1.build_signed_request("GET", "/v1/bridge/health", timestamp_ms_override=int(clock.now * 1000))
            err = c1.send_raw_frame(f)
            assert err["type"] == "error" and err["error_code"] == "SessionExpiredError"
        finally:
            c1.close()

        # Absolute TTL check (keep active every 3s until past 10s TTL)
        c2 = NamedPipeASGITransportClient(pipe_name, secret)
        c2.connect()
        try:
            for _ in range(3):
                clock.now += 3.0
                f = c2.build_signed_request("GET", "/v1/bridge/health", timestamp_ms_override=int(clock.now * 1000))
                assert c2.send_raw_frame(f)["type"] == "response"
            clock.now += 2.0  # 11s total > 10s TTL
            f_exp = c2.build_signed_request("GET", "/v1/bridge/health", timestamp_ms_override=int(clock.now * 1000))
            err = c2.send_raw_frame(f_exp)
            assert err["type"] == "error" and err["error_code"] == "SessionExpiredError"
        finally:
            c2.close()
    finally:
        server.stop()


def test_malformed_and_oversized_messages_handled_safely() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
    )
    server.start()
    try:
        # 1. Invalid JSON bytes during handshake
        h_bad_json = win32file.CreateFile(
            pipe_name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None, win32con.OPEN_EXISTING, 0, None
        )
        try:
            _ = read_frame(h_bad_json)  # challenge
            garbage = b"{not-valid-json"
            win32file.WriteFile(h_bad_json, struct.pack(">I", len(garbage)) + garbage)
            err = read_frame(h_bad_json)
            assert err["type"] == "error" and err["error_code"] == "MalformedFrameError"
        finally:
            win32api.CloseHandle(h_bad_json)

        # 2. Oversized frame header (> MAX_FRAME_BYTES)
        h_big = win32file.CreateFile(
            pipe_name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None, win32con.OPEN_EXISTING, 0, None
        )
        try:
            _ = read_frame(h_big)
            win32file.WriteFile(h_big, struct.pack(">I", MAX_FRAME_BYTES + 1024))
            err = read_frame(h_big)
            assert err["type"] == "error" and err["error_code"] == "MalformedFrameError"
        finally:
            win32api.CloseHandle(h_big)

        # 3. Malformed request fields after valid handshake (invalid base64, invalid path)
        c = NamedPipeASGITransportClient(pipe_name, secret)
        c.connect()
        try:
            bad_req = c.build_signed_request("GET", "/v1/bridge/health")
            bad_req["body_b64"] = "!!!not-base64!!!"
            err = c.send_raw_frame(bad_req)
            assert err["type"] == "error" and err["error_code"] == "MalformedFrameError"
        finally:
            c.close()

        # 4. Server remains healthy and serves valid clients after malformed attempts
        c_ok = NamedPipeASGITransportClient(pipe_name, secret)
        c_ok.connect()
        try:
            resp = c_ok.request("GET", "/v1/bridge/health")
            assert resp.status_code == 200
        finally:
            c_ok.close()
    finally:
        server.stop()


def test_concurrent_authenticated_sessions_isolated() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
    )
    server.start()
    c1 = NamedPipeASGITransportClient(pipe_name, secret)
    c2 = NamedPipeASGITransportClient(pipe_name, secret)
    try:
        c1.connect()
        c2.connect()
        assert c1.session_id != c2.session_id

        r1 = json.loads(c1.request("GET", "/v1/bridge/session").body)
        r2 = json.loads(c2.request("GET", "/v1/bridge/session").body)
        assert r1["bridge"]["session_id"] == c1.session_id
        assert r2["bridge"]["session_id"] == c2.session_id
        assert r1["bridge"]["seq"] == 1
        assert r2["bridge"]["seq"] == 1
    finally:
        c1.close()
        c2.close()
        server.stop()


def test_non_ascii_asgi_raw_path_and_internal_error_sanitized() -> None:
    app = FastAPI()

    @app.get("/v1/probe/{item}")
    async def unicode_route(item: str, request: Request, q: str = "") -> dict[str, object]:
        return {
            "item": item,
            "q": q,
            "raw_path_ascii": request.scope["raw_path"].decode("ascii"),
            "query_bytes": request.scope["query_string"].decode("ascii"),
        }

    @app.get("/v1/probe-boom")
    async def boom_route() -> dict[str, str]:
        raise RuntimeError("sensitive-internal-secret-do-not-leak")

    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    server = NamedPipeASGIServer(
        asgi_app=app,
        pipe_name=pipe_name,
        bootstrap_secret=secret,
    )
    server.start()
    client = NamedPipeASGITransportClient(pipe_name, secret)
    try:
        client.connect()

        resp = client.request("GET", "/v1/probe/café?q=naïve")
        assert resp.status_code == 200
        body = json.loads(resp.body)
        assert body["item"] == "café"
        assert body["q"] == "naïve"
        assert body["raw_path_ascii"] == "/v1/probe/caf%C3%A9"
        assert body["query_bytes"] == "q=na%C3%AFve"

        # Unexpected handler exception must return safe InternalBridgeError and drop session cleanly
        err_frame = client.send_raw_frame(client.build_signed_request("GET", "/v1/probe-boom"))
        assert err_frame["type"] == "error"
        assert err_frame["error_code"] == "InternalBridgeError"
        assert "sensitive-internal-secret-do-not-leak" not in err_frame["detail"]
    finally:
        client.close()
        server.stop()


def test_worker_thread_pruning_and_stalled_handshake_timeout() -> None:
    pipe_name = _unique_test_pipe()
    secret = secrets.token_bytes(32)
    server = NamedPipeASGIServer(
        asgi_app=create_bridge_probe_app(),
        pipe_name=pipe_name,
        bootstrap_secret=secret,
        handshake_timeout_s=0.3,
    )
    server.start()
    try:
        # Rapid connect/disconnect cycles must prune completed worker threads
        for _ in range(4):
            c = NamedPipeASGITransportClient(pipe_name, secret)
            c.connect()
            assert c.request("GET", "/v1/bridge/health").status_code == 200
            c.close()

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and server.active_worker_count > 0:
            time.sleep(0.05)
        assert server.active_worker_count == 0

        # Stalled client sends nothing after reading challenge -> server aborts handshake cleanly
        stalled = win32file.CreateFile(
            pipe_name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None, win32con.OPEN_EXISTING, 0, None
        )
        try:
            challenge = read_frame(stalled)
            assert challenge["type"] == "challenge"
            time.sleep(0.45)
            err = read_frame(stalled)
            assert err["type"] == "error" and err["error_code"] == "PipeAuthError"
            with pytest.raises(EOFError):
                read_frame(stalled)
        finally:
            win32api.CloseHandle(stalled)

        # Valid client still succeeds afterward
        c_ok = NamedPipeASGITransportClient(pipe_name, secret)
        c_ok.connect()
        try:
            assert c_ok.request("GET", "/v1/bridge/health").status_code == 200
        finally:
            c_ok.close()
    finally:
        server.stop()
