"""areid Core Daemon entrypoint hosting authenticated Named Pipe-to-ASGI runtime."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import signal
import sys
import threading
from pathlib import Path

from arei_core.windows_bridge import CredentialVault, NamedPipeASGIServer, default_pipe_name

from .app import CoreRuntime, CoreRuntimeConfig, create_core_app


class AreidDaemon:
    """Manages lifecycle of CoreRuntime + NamedPipeASGIServer."""

    def __init__(
        self,
        *,
        runtime: CoreRuntime,
        pipe_name: str,
        bootstrap_secret: bytes,
        allowed_executable_paths: tuple[str, ...] | list[str] | None = None,
    ) -> None:
        self.runtime = runtime
        self.pipe_name = pipe_name
        self.app = create_core_app(runtime)
        self.server = NamedPipeASGIServer(
            asgi_app=self.app,
            pipe_name=pipe_name,
            bootstrap_secret=bootstrap_secret,
            allowed_executable_paths=allowed_executable_paths,
            session_revocation_check=runtime.sessions.is_revoked,
            on_session_created=runtime.register_pipe_session,
        )

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        try:
            asyncio.run(self.runtime.local_runtime.unload(reason="daemon_shutdown"))
        except Exception:
            pass
        self.server.stop()
        self.runtime.keys.lock_memory()


def _provision_bootstrap_secret(vault_prefix: str, key_name: str) -> bytes:
    """Load or mint DPAPI-vaulted Named Pipe bootstrap secret without exposing it to stdout."""
    env_hex = os.environ.get("AREI_PIPE_BOOTSTRAP_HEX")
    if env_hex:
        return bytes.fromhex(env_hex.strip())
    vault = CredentialVault(prefix=vault_prefix)
    existing = vault.get_secret(key_name)
    if existing and len(existing) >= 32:
        return existing
    fresh = secrets.token_bytes(32)
    vault.set_secret(key_name, fresh)
    return fresh


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="A-Rei Core Daemon (areid)")
    parser.add_argument("--data-dir", type=Path, default=Path.home() / "AppData" / "Local" / "A-Rei")
    parser.add_argument("--pipe-name", type=str, default=default_pipe_name())
    parser.add_argument("--vault-prefix", type=str, default="A-Rei:")
    parser.add_argument("--bootstrap-vault-key", type=str, default="pipe-bootstrap-secret")
    parser.add_argument("--allowed-exe", action="append", default=[])
    args = parser.parse_args(argv)

    bootstrap = _provision_bootstrap_secret(args.vault_prefix, args.bootstrap_vault_key)
    runtime = CoreRuntime(
        config=CoreRuntimeConfig(data_dir=args.data_dir, vault_prefix=args.vault_prefix)
    )
    daemon = AreidDaemon(
        runtime=runtime,
        pipe_name=args.pipe_name,
        bootstrap_secret=bootstrap,
        allowed_executable_paths=args.allowed_exe or None,
    )

    stop_evt = threading.Event()

    def _on_signal(_sig: int, _frame: object) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    daemon.start()
    print(json.dumps({"status": "ready", "pipe_name": args.pipe_name}), flush=True)
    try:
        while not stop_evt.wait(timeout=0.5):
            pass
    finally:
        daemon.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
