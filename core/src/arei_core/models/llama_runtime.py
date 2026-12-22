"""Managed embedded llama-server lifecycle with RAM Governor gating and safe E-Stop unload."""
from __future__ import annotations

import asyncio
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Sequence

import httpx

from arei_core.security import SecretRedactor

from .errors import ModelGatewayError, ProviderTransportError
from .providers import ChatMessage, ProviderResponse, UsageStats
from .ram_governor import DEFAULT_MODEL_PROFILES, ModelProfile, RamGovernor


class WorkerState(StrEnum):
    UNLOADED = "UNLOADED"
    LOADING = "LOADING"
    READY = "READY"
    INFERRING = "INFERRING"
    CANCELLATION_REQUESTED = "CANCELLATION_REQUESTED"
    STOPPED = "STOPPED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class LlamaServerConfig:
    cache_root: Path = Path(r"C:\Projects\A-Rei\.phase0-cache\llama")
    backend: str = "cpu"  # "cpu" | "vulkan"
    threads: int = 6
    startup_timeout_s: float = 45.0
    request_timeout_s: float = 120.0
    grace_stop_timeout_s: float = 3.0


def _pick_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class LlamaServerManager:
    """Owns the local llama-server child process and cooperates with RAM Governor and E-Stop."""

    def __init__(
        self,
        *,
        ram_governor: RamGovernor,
        redactor: SecretRedactor,
        config: LlamaServerConfig | None = None,
        profiles: dict[str, ModelProfile] | None = None,
        now_fn: callable | None = None,
    ) -> None:
        self._governor = ram_governor
        self._redactor = redactor
        self.config = config or LlamaServerConfig()
        self.profiles = dict(profiles or DEFAULT_MODEL_PROFILES)
        self._now_fn = now_fn or time.time
        self._lock = threading.Lock()
        self._state = WorkerState.UNLOADED
        self._proc: subprocess.Popen[bytes] | None = None
        self._port: int | None = None
        self._api_key: str | None = None
        self._key_file_path: Path | None = None
        self._active_model_id: str | None = None
        self._last_used_at: float = 0.0
        self._cancel_event = asyncio.Event()
        self._last_error: str | None = None

    @property
    def state(self) -> WorkerState:
        with self._lock:
            return self._state

    @property
    def active_model_id(self) -> str | None:
        with self._lock:
            return self._active_model_id

    @property
    def worker_pid(self) -> int | None:
        with self._lock:
            return self._proc.pid if self._proc and self._proc.poll() is None else None

    def get_status(self) -> dict[str, object]:
        pid = self.worker_pid
        return {
            "state": self.state.value,
            "active_model_id": self.active_model_id,
            "backend": self.config.backend,
            "pid": pid,
            "rss_gib": self._governor.active_worker_rss_gib().get("llama-server", 0.0),
            "last_used_at": self._last_used_at,
            "last_error": self._last_error,
        }

    def _binary_path(self) -> Path:
        subdir = "bin-vulkan" if self.config.backend == "vulkan" else "bin-cpu"
        return self.config.cache_root / subdir / "llama-server.exe"

    def _model_path(self, profile: ModelProfile) -> Path:
        return self.config.cache_root / profile.filename

    async def ensure_loaded(self, model_id: str = "qwen2.5-3b-q4_k_m") -> None:
        """Gate via fresh OS RAM check, then spawn llama-server on loopback if not already loaded."""
        profile = self.profiles.get(model_id)
        if profile is None:
            raise ModelGatewayError(f"Unknown local model profile '{model_id}'.")

        if (
            self.state in (WorkerState.READY, WorkerState.INFERRING)
            and self.active_model_id == model_id
            and self._proc is not None
            and self._proc.poll() is None
        ):
            return

        # Enforce RAM Governor BEFORE unloading or spawning anything unsafe
        self._governor.require_admission(profile)

        if self._proc is not None and self._proc.poll() is None:
            await self.unload(reason=f"switching_to_{model_id}")

        exe_path = self._binary_path()
        model_path = self._model_path(profile)
        if not exe_path.exists():
            raise ModelGatewayError(f"Local llama-server binary missing: {exe_path}")
        if not model_path.exists():
            raise ModelGatewayError(f"Local model weights missing: {model_path}")

        port = _pick_loopback_port()
        api_key = secrets.token_urlsafe(24)
        self._redactor.register_secret(api_key)

        fd, raw_key_path = tempfile.mkstemp(prefix="arei-llama-", suffix=".key")
        key_file = Path(raw_key_path)
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write(api_key + "\n")

        cmd = [
            str(exe_path),
            "-m",
            str(model_path),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "-c",
            str(profile.default_ctx_size),
            "-t",
            str(self.config.threads),
            "--no-webui",
            "--api-key-file",
            str(key_file),
        ]

        with self._lock:
            self._state = WorkerState.LOADING
            self._last_error = None
            self._cancel_event.clear()
            self._port = port
            self._api_key = api_key
            self._key_file_path = key_file
            self._active_model_id = model_id
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            self._governor.register_worker_pid("llama-server", self._proc.pid)

        deadline = time.monotonic() + self.config.startup_timeout_s
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                while time.monotonic() < deadline:
                    if self._cancel_event.is_set():
                        await self.unload(reason="cancelled_during_startup")
                        raise ModelGatewayError("Local model startup cancelled.")
                    if self._proc.poll() is not None:
                        raise ModelGatewayError(
                            f"llama-server exited prematurely during load (code={self._proc.returncode})."
                        )
                    try:
                        r = await client.get(
                            f"http://127.0.0.1:{port}/health",
                            headers={"authorization": f"Bearer {api_key}"},
                        )
                        if r.status_code == 200:
                            with self._lock:
                                self._state = WorkerState.READY
                                self._last_used_at = self._now_fn()
                            return
                    except httpx.HTTPError:
                        pass
                    await asyncio.sleep(0.25)
            raise ModelGatewayError("llama-server readiness check timed out.")
        except Exception as exc:
            with self._lock:
                self._state = WorkerState.ERROR
                self._last_error = self._redactor.scrub_text(str(exc))
            await self.unload(reason="startup_failure")
            raise

    async def chat_completion(
        self,
        *,
        model_id: str,
        messages: Sequence[ChatMessage],
        max_tokens: int = 256,
        temperature: float = 0.2,
    ) -> ProviderResponse:
        await self.ensure_loaded(model_id)
        if self._cancel_event.is_set():
            raise ModelGatewayError("Inference blocked: cancellation_requested is active.")

        assert self._port is not None and self._api_key is not None
        url = f"http://127.0.0.1:{self._port}/v1/chat/completions"
        payload = {
            "model": model_id,
            "messages": [
                {"role": m.role, "content": self._redactor.scrub_text(m.content)}
                for m in messages
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": False,
        }

        with self._lock:
            self._state = WorkerState.INFERRING
            self._last_used_at = self._now_fn()

        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.config.request_timeout_s, connect=5.0)
            ) as client:
                task = asyncio.create_task(
                    client.post(
                        url,
                        headers={
                            "authorization": f"Bearer {self._api_key}",
                            "content-type": "application/json",
                        },
                        json=payload,
                    )
                )
                cancel_wait = asyncio.create_task(self._cancel_event.wait())
                done, pending = await asyncio.wait(
                    {task, cancel_wait}, return_when=asyncio.FIRST_COMPLETED
                )
                for p in pending:
                    p.cancel()
                if self._cancel_event.is_set() or task not in done:
                    raise ModelGatewayError("Local inference aborted due to cancellation_requested.")
                resp = task.result()
        except ModelGatewayError:
            raise
        except httpx.TimeoutException as exc:
            raise ProviderTransportError(f"llama-server inference timed out: {type(exc).__name__}") from exc
        except httpx.HTTPError as exc:
            raise ProviderTransportError(f"llama-server transport error: {type(exc).__name__}") from exc
        finally:
            with self._lock:
                if self._state == WorkerState.INFERRING:
                    self._state = WorkerState.READY
                self._last_used_at = self._now_fn()

        if resp.status_code >= 400:
            raise ProviderTransportError(f"llama-server returned HTTP {resp.status_code}.")

        data = resp.json()
        choices = data.get("choices") or []
        text = str(choices[0].get("message", {}).get("content", "")) if choices else ""
        usage_raw = data.get("usage") or {}
        prompt_tok = int(usage_raw.get("prompt_tokens", 0))
        comp_tok = int(usage_raw.get("completion_tokens", 0))
        total_tok = int(usage_raw.get("total_tokens", prompt_tok + comp_tok))
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ProviderResponse(
            provider_id="local_llama",
            model_name=model_id,
            text=text,
            usage=UsageStats(prompt_tok, comp_tok, total_tok, 0.0),
            latency_ms=elapsed_ms,
        )

    def request_cancellation(self) -> None:
        """Immediate cooperative cancellation signal (transitions to CANCELLATION_REQUESTED)."""
        with self._lock:
            if self._state in (WorkerState.LOADING, WorkerState.READY, WorkerState.INFERRING):
                self._state = WorkerState.CANCELLATION_REQUESTED
            self._cancel_event.set()

    async def unload(self, *, reason: str = "manual_unload") -> WorkerState:
        """Gracefully terminate llama-server, force-kill after grace window, confirm STOPPED."""
        self.request_cancellation()
        proc = self._proc
        key_file = self._key_file_path
        if proc is not None and proc.poll() is None:
            proc.terminate()
            deadline = time.monotonic() + self.config.grace_stop_timeout_s
            while proc.poll() is None and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            if proc.poll() is None:
                proc.kill()
                await asyncio.to_thread(proc.wait, 2.0)

        self._governor.register_worker_pid("llama-server", None)
        if key_file is not None:
            try:
                key_file.unlink(missing_ok=True)
            except OSError:
                pass

        with self._lock:
            self._proc = None
            self._port = None
            self._api_key = None
            self._key_file_path = None
            self._active_model_id = None
            self._state = WorkerState.STOPPED
            return self._state

    async def check_idle_or_pressure_unload(self) -> str | None:
        """Unload idle or pressure-bound worker cleanly when needed."""
        if self._proc is None or self._proc.poll() is not None:
            return None
        under_pressure, _ = self._governor.pressure_unload_needed()
        if under_pressure:
            await self.unload(reason="ram_pressure")
            return "ram_pressure"
        if (self._now_fn() - self._last_used_at) >= self._governor.config.idle_unload_ttl_s:
            await self.unload(reason="idle_ttl")
            return "idle_ttl"
        return None
