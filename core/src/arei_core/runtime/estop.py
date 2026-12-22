"""Out-of-band Emergency Stop controller with explicit state separation & 4-bucket reconciliation."""
from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from arei_core.models import LlamaServerManager
from arei_core.security import AuditLogger, AuthTier, AutonomyLevel, PolicyEnforcementPoint, RiskTier

from .orchestrator import OrchestratedTask, TaskOrchestrator, TaskPhase


class EstopPhase(StrEnum):
    IDLE = "IDLE"
    CANCELLATION_REQUESTED = "CANCELLATION_REQUESTED"
    CONFIRMED_STOPPED = "CONFIRMED_STOPPED"


@dataclass
class EstopReconciliationReport:
    cancelled_before_start: list[dict[str, str]] = field(default_factory=list)
    safely_stopped_or_rolled_back: list[dict[str, str]] = field(default_factory=list)
    completed_before_halt: list[dict[str, str]] = field(default_factory=list)
    needs_review: list[dict[str, str]] = field(default_factory=list)
    during_r3_r4: bool = False
    anomaly_detected: bool = False
    reason: str = ""
    gate_frozen_ms: float = 0.0
    cancellation_requested_at: float = 0.0
    confirmed_stopped_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EmergencyStopController:
    """Implements D-05 6-stage Emergency Stop and 3-tier owner resume rules."""

    def __init__(
        self,
        *,
        pep: PolicyEnforcementPoint,
        audit_logger: AuditLogger,
        orchestrator: TaskOrchestrator,
        local_runtime: LlamaServerManager,
    ) -> None:
        self._pep = pep
        self._audit = audit_logger
        self._orchestrator = orchestrator
        self._local = local_runtime
        self._lock = threading.Lock()
        self._estop_phase = EstopPhase.IDLE
        self._report: EstopReconciliationReport | None = None
        self._active_async_tasks: list[asyncio.Task[Any]] = []

    @property
    def estop_phase(self) -> EstopPhase:
        with self._lock:
            return self._estop_phase

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "estop_phase": self._estop_phase.value,
                "system_state": self._pep.system_state.value,
                "confirmed_stopped": self._estop_phase == EstopPhase.CONFIRMED_STOPPED,
                "cancellation_requested": self._estop_phase in (
                    EstopPhase.CANCELLATION_REQUESTED,
                    EstopPhase.CONFIRMED_STOPPED,
                ),
                "reconciliation": self._report.to_dict() if self._report else None,
            }

    def trigger_immediate(
        self,
        *,
        reason: str = "Owner triggered Emergency Stop",
        during_r3_r4: bool = False,
        anomaly_detected: bool = False,
    ) -> dict[str, Any]:
        """Stage 1-2 synchronous out-of-band trigger:
        T=0ms PEP freeze + outbound lock + cancellation_requested signals.
        Explicitly does NOT report confirmed_stopped until finalize() finishes stopping workers.
        """
        t0 = time.perf_counter()
        self._pep.enter_emergency_halt(reason=reason, during_r3_r4=during_r3_r4 or anomaly_detected)
        queued_cancelled, active_async = self._orchestrator.apply_halt_to_tasks()
        self._local.request_cancellation()
        freeze_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        now = time.time()

        report = EstopReconciliationReport(
            cancelled_before_start=queued_cancelled,
            during_r3_r4=during_r3_r4,
            anomaly_detected=anomaly_detected,
            reason=reason,
            gate_frozen_ms=freeze_ms,
            cancellation_requested_at=now,
            confirmed_stopped_at=None,
        )
        with self._lock:
            self._estop_phase = EstopPhase.CANCELLATION_REQUESTED
            self._report = report
            self._active_async_tasks = active_async

        self._audit.append_event(
            actor_type="owner",
            actor_id="owner",
            action_type="security.estop_cancellation_requested",
            target_summary=reason,
            risk_tier=RiskTier.R4.label if (during_r3_r4 or anomaly_detected) else RiskTier.R3.label,
            autonomy_level=int(AutonomyLevel.L0),
            auth_tier_used=AuthTier.TIER_1.value,
            policy_decision="CANCELLATION_REQUESTED",
            outcome_status="IN_PROGRESS",
            metadata={"gate_frozen_ms": freeze_ms, "queued_cancelled": len(queued_cancelled)},
        )
        return self.status()

    async def finalize(self, *, grace_timeout_s: float = 3.0) -> dict[str, Any]:
        """Stage 3-6 async finalization: wait for cooperative stop/kill, reconcile 4 buckets, confirm stopped."""
        with self._lock:
            active_async = list(self._active_async_tasks)
            report = self._report or EstopReconciliationReport()

        if active_async:
            _done, pending = await asyncio.wait(active_async, timeout=grace_timeout_s)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

        await self._local.unload(reason="emergency_stop")

        # Partition all tasks affected since halt into exact 4 reconciliation buckets
        safely_stopped: list[dict[str, str]] = []
        completed_before: list[dict[str, str]] = []
        needs_review: list[dict[str, str]] = []

        for t in self._orchestrator.list_tasks():
            entry = {"task_id": t.task_id, "goal": t.goal, "route": t.route}
            if t.reconciliation_bucket == "cancelled_before_start":
                continue  # already recorded in queued_cancelled
            if t.external_in_flight or t.reconciliation_bucket == "needs_review":
                if t.phase == TaskPhase.CANCELLATION_REQUESTED:
                    t.transition(TaskPhase.CONFIRMED_STOPPED)
                needs_review.append(
                    {
                        **entry,
                        "guidance": "External HTTP request was already dispatched prior to halt; inspect remote state.",
                    }
                )
            elif t.phase == TaskPhase.COMPLETED:
                completed_before.append(entry)
            elif t.phase in (TaskPhase.CANCELLATION_REQUESTED, TaskPhase.CONFIRMED_STOPPED):
                if t.phase == TaskPhase.CANCELLATION_REQUESTED:
                    t.transition(TaskPhase.CONFIRMED_STOPPED)
                safely_stopped.append(entry)

        now = time.time()
        with self._lock:
            report.safely_stopped_or_rolled_back = safely_stopped
            report.completed_before_halt = completed_before
            report.needs_review = needs_review
            report.confirmed_stopped_at = now
            self._report = report
            self._active_async_tasks = []
            self._estop_phase = EstopPhase.CONFIRMED_STOPPED

        self._audit.append_event(
            actor_type="owner",
            actor_id="owner",
            action_type="security.estop_confirmed_stopped",
            target_summary=report.reason,
            risk_tier=RiskTier.R4.label if (report.during_r3_r4 or report.anomaly_detected) else RiskTier.R3.label,
            autonomy_level=int(AutonomyLevel.L0),
            auth_tier_used=AuthTier.TIER_1.value,
            policy_decision="CONFIRMED_STOPPED",
            outcome_status="RECONCILED",
            metadata={
                "cancelled_before_start": len(report.cancelled_before_start),
                "safely_stopped": len(safely_stopped),
                "completed_before_halt": len(completed_before),
                "needs_review": len(needs_review),
            },
        )
        return self.status()

    async def trigger_and_confirm(
        self,
        *,
        reason: str = "Owner triggered Emergency Stop",
        during_r3_r4: bool = False,
        anomaly_detected: bool = False,
        grace_timeout_s: float = 3.0,
    ) -> dict[str, Any]:
        self.trigger_immediate(
            reason=reason,
            during_r3_r4=during_r3_r4,
            anomaly_detected=anomaly_detected,
        )
        return await self.finalize(grace_timeout_s=grace_timeout_s)

    def resume(
        self,
        *,
        owner_confirmed_ui: bool,
        step_up_verified: bool = False,
        run_integrity_check: bool = True,
    ) -> dict[str, Any]:
        """Enforce D-05 resume rules:
        - Normal halt: Tier 2 Trusted UI Confirmation.
        - Halt during R3/R4 or security anomaly: Tier 3 Fresh Step-Up + integrity verification.
        """
        with self._lock:
            report = self._report
            critical = bool(report and (report.during_r3_r4 or report.anomaly_detected))

        self._pep.resume_from_halt(
            owner_confirmed_ui=owner_confirmed_ui,
            step_up_verified=step_up_verified,
            was_r3_r4_or_anomaly=critical,
            integrity_checked=run_integrity_check,
        )
        self._orchestrator.unlock_outbound()
        with self._lock:
            self._estop_phase = EstopPhase.IDLE
        return self.status()
