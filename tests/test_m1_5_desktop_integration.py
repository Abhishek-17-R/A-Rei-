"""M1.5 integration tests: areid CLI startup, production --allowed-exe enforcement, and WebView secret isolation."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from arei_core.windows_bridge import (
    ClientIdentityError,
    NamedPipeASGITransportClient,
    get_owner_sid_string,
)


def _unique_pipe() -> str:
    return rf"\\.\pipe\arei-test-m15-{get_owner_sid_string()}-{secrets.token_hex(6)}"


def test_areid_cli_enforces_production_allowed_exe_and_hides_bootstrap(tmp_path: Path) -> None:
    pipe_blocked = _unique_pipe()
    bootstrap = secrets.token_bytes(32)
    bootstrap_hex = bootstrap.hex()
    env = dict(os.environ)
    env["AREI_PIPE_BOOTSTRAP_HEX"] = bootstrap_hex

    fake_desktop_exe = r"C:\Projects\A-Rei\apps\desktop\src-tauri\target\release\A-Rei.exe"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "arei_core.runtime.daemon",
            "--data-dir",
            str(tmp_path / "d1"),
            "--pipe-name",
            pipe_blocked,
            "--vault-prefix",
            f"A-Rei-Test-M15-{secrets.token_hex(4)}:",
            "--allowed-exe",
            fake_desktop_exe,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        assert bootstrap_hex not in ready_line
        ready = json.loads(ready_line)
        assert ready["status"] == "ready"
        assert ready["pipe_name"] == pipe_blocked

        # Current python.exe client MUST be rejected via GetNamedPipeClientProcessId + QueryFullProcessImageNameW
        client = NamedPipeASGITransportClient(pipe_blocked, bootstrap)
        try:
            with pytest.raises(ClientIdentityError, match="ClientIdentityError"):
                client.connect()
        finally:
            client.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    # Second launch allowing current test executable connects & serves health cleanly
    pipe_ok = _unique_pipe()
    current_real_exe = getattr(sys, "_base_executable", sys.executable)
    proc2 = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "arei_core.runtime.daemon",
            "--data-dir",
            str(tmp_path / "d2"),
            "--pipe-name",
            pipe_ok,
            "--vault-prefix",
            f"A-Rei-Test-M15-OK-{secrets.token_hex(4)}:",
            "--allowed-exe",
            current_real_exe,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc2.stdout is not None
        ready2 = json.loads(proc2.stdout.readline().strip())
        assert ready2["status"] == "ready"
        c_ok = NamedPipeASGITransportClient(pipe_ok, bootstrap)
        try:
            c_ok.connect()
            h = json.loads(c_ok.request("GET", "/v1/health").body)
            assert h["status"] == "ok"
            assert h["hotkeys"]["primary"]["chord"] == "Ctrl+Alt+F12"
        finally:
            c_ok.close()
    finally:
        proc2.terminate()
        proc2.wait(timeout=5)


def test_desktop_webview_source_contains_zero_localstorage_or_raw_secrets() -> None:
    desktop_src = Path(__file__).resolve().parents[1] / "apps" / "desktop" / "src"
    for ts_file in desktop_src.rglob("*.ts*"):
        text = ts_file.read_text(encoding="utf-8")
        assert "localStorage" not in text
        assert "sessionStorage" not in text
        assert "AREI_PIPE_BOOTSTRAP_HEX" not in text
        assert "AIza" not in text and "sk-ant-" not in text
