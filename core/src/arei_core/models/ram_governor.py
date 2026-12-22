"""Real-RSS RAM Governor implementing D-08C and Phase 0 calibrated admission formula."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

import psutil

from .errors import RamAdmissionDeniedError

_GIB = 1024 ** 3


@dataclass(frozen=True)
class ModelProfile:
    """Measured resource and file metadata for a candidate local LLM."""

    model_id: str
    display_name: str
    size_tier: str  # "1.5b" | "3b" | "7b"
    filename: str
    measured_peak_rss_gib: float
    default_ctx_size: int = 4096
    enabled_by_default: bool = True


DEFAULT_MODEL_PROFILES: dict[str, ModelProfile] = {
    "qwen2.5-3b-q4_k_m": ModelProfile(
        model_id="qwen2.5-3b-q4_k_m",
        display_name="Qwen 2.5 3B Instruct (Q4_K_M)",
        size_tier="3b",
        filename="qwen2.5-3b-instruct-q4_k_m.gguf",
        measured_peak_rss_gib=3.28,
        default_ctx_size=4096,
        enabled_by_default=True,
    ),
    "qwen2.5-1.5b-q4_k_m": ModelProfile(
        model_id="qwen2.5-1.5b-q4_k_m",
        display_name="Qwen 2.5 1.5B Instruct (Q4_K_M)",
        size_tier="1.5b",
        filename="qwen2.5-1.5b-instruct-q4_k_m.gguf",
        measured_peak_rss_gib=1.64,
        default_ctx_size=2048,
        enabled_by_default=True,
    ),
    "qwen2.5-7b-q4_k_m": ModelProfile(
        model_id="qwen2.5-7b-q4_k_m",
        display_name="Qwen 2.5 7B Instruct (Q4_K_M)",
        size_tier="7b",
        filename="qwen2.5-7b-instruct-q4_k_m.gguf",
        measured_peak_rss_gib=7.20,
        default_ctx_size=2048,
        enabled_by_default=False,  # Disabled by default on 16 GB Windows laptop
    ),
}


@dataclass
class RamGovernorConfig:
    """Owner-configurable provisional thresholds calibrated from Phase 0 hardware telemetry."""

    critical_free_ram_reserve_gib: float = 1.50
    core_ui_runtime_headroom_gib: float = 0.50
    critical_unload_ram_gib: float = 1.50
    critical_used_pct: float = 92.0
    concurrency_mutex_floor_gib: float = 5.80
    idle_unload_ttl_s: float = 300.0
    allow_7b_override: bool = False


@dataclass(frozen=True)
class RamSnapshot:
    total_gib: float
    available_gib: float
    used_pct: float


@dataclass(frozen=True)
class AdmissionDecision:
    allowed: bool
    model_id: str
    reason_code: str
    required_available_gib: float
    observed_available_gib: float
    used_pct: float
    guidance: str
    checked_at: float = field(default_factory=time.time)


def default_memory_probe() -> RamSnapshot:
    vm = psutil.virtual_memory()
    return RamSnapshot(
        total_gib=round(vm.total / _GIB, 3),
        available_gib=round(vm.available / _GIB, 3),
        used_pct=round(float(vm.percent), 2),
    )


def measure_process_rss_gib(pid: int | None) -> float:
    """Measure live OS working-set / RSS of a running worker process safely."""
    if not pid:
        return 0.0
    try:
        proc = psutil.Process(pid)
        return round(proc.memory_info().rss / _GIB, 3)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0.0


class RamGovernor:
    """Monitors live OS free RAM + actual worker RSS and gates local model admission."""

    def __init__(
        self,
        *,
        config: RamGovernorConfig | None = None,
        mem_probe_fn: Callable[[], RamSnapshot] | None = None,
        rss_probe_fn: Callable[[int | None], float] | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.config = config or RamGovernorConfig()
        self._mem_probe = mem_probe_fn or default_memory_probe
        self._rss_probe = rss_probe_fn or measure_process_rss_gib
        self._now_fn = now_fn or time.time
        self._lock = threading.Lock()
        self._active_workers: dict[str, int] = {}

    def required_available_gib(self, profile: ModelProfile) -> float:
        """Exact admission formula:
        Required Available RAM >= Measured Peak Model RSS + Critical Reserve + Core/UI Headroom.
        """
        return round(
            profile.measured_peak_rss_gib
            + self.config.critical_free_ram_reserve_gib
            + self.config.core_ui_runtime_headroom_gib,
            3,
        )

    def snapshot(self) -> RamSnapshot:
        return self._mem_probe()

    def register_worker_pid(self, worker_name: str, pid: int | None) -> None:
        with self._lock:
            if pid is None:
                self._active_workers.pop(worker_name, None)
            else:
                self._active_workers[worker_name] = pid

    def active_worker_rss_gib(self) -> dict[str, float]:
        with self._lock:
            items = list(self._active_workers.items())
        return {name: self._rss_probe(pid) for name, pid in items}

    def evaluate_admission(self, profile: ModelProfile) -> AdmissionDecision:
        """Perform a fresh OS available-RAM check immediately before loading a local model."""
        required = self.required_available_gib(profile)
        snap = self.snapshot()

        if profile.size_tier == "7b" and not self.config.allow_7b_override:
            return AdmissionDecision(
                allowed=False,
                model_id=profile.model_id,
                reason_code="DENIED_7B_DISABLED_BY_DEFAULT",
                required_available_gib=required,
                observed_available_gib=snap.available_gib,
                used_pct=snap.used_pct,
                guidance=(
                    f"{profile.display_name} (~{profile.measured_peak_rss_gib:.2f} GiB RSS) is disabled "
                    "by default on 16 GB systems. Use 3B Q4_K_M, 1.5B fallback, or cloud API."
                ),
                checked_at=self._now_fn(),
            )

        if snap.available_gib < required or snap.used_pct >= self.config.critical_used_pct:
            return AdmissionDecision(
                allowed=False,
                model_id=profile.model_id,
                reason_code="DENIED_INSUFFICIENT_RAM",
                required_available_gib=required,
                observed_available_gib=snap.available_gib,
                used_pct=snap.used_pct,
                guidance=(
                    f"Available RAM ({snap.available_gib:.2f} GiB, {snap.used_pct:.1f}% used) is below "
                    f"the provisional {required:.2f} GiB threshold for {profile.display_name}. "
                    "Close heavy background apps, switch to 1.5B fallback, or use cloud inference if permitted."
                ),
                checked_at=self._now_fn(),
            )

        return AdmissionDecision(
            allowed=True,
            model_id=profile.model_id,
            reason_code="ADMISSION_GRANTED",
            required_available_gib=required,
            observed_available_gib=snap.available_gib,
            used_pct=snap.used_pct,
            guidance="Sufficient RAM headroom confirmed.",
            checked_at=self._now_fn(),
        )

    def require_admission(self, profile: ModelProfile) -> AdmissionDecision:
        decision = self.evaluate_admission(profile)
        if not decision.allowed:
            raise RamAdmissionDeniedError(
                decision.guidance,
                model_id=decision.model_id,
                reason_code=decision.reason_code,
                required_gib=decision.required_available_gib,
                available_gib=decision.observed_available_gib,
                guidance=decision.guidance,
            )
        return decision

    def pressure_unload_needed(self) -> tuple[bool, RamSnapshot]:
        snap = self.snapshot()
        under_pressure = (
            snap.available_gib < self.config.critical_unload_ram_gib
            or snap.used_pct >= self.config.critical_used_pct
        )
        return under_pressure, snap
