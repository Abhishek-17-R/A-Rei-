"""Typed Phase 1 conversational Task Orchestrator with cooperative E-Stop tracking."""
from __future__ import annotations

import asyncio
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from arei_core.models import (
    CloudBlockedError,
    GatewayRequest,
    GatewayResult,
    ModelGateway,
    ModelGatewayError,
    RamAdmissionDeniedError,
)
from arei_core.security import (
    AuthorizationRequiredError,
    EmergencyHaltedError,
    PolicyDeniedError,
    SecretRedactor,
)


class TaskPhase(StrEnum):
    RECEIVED = "received"
    UNDERSTOOD = "understood"
    PLANNING = "planning"
    PERMISSION_CHECK = "permission_check"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    FAILED = "failed"
    AWAITING_APPROVAL = "awaiting_approval"
    CANCELLATION_REQUESTED = "cancellation_requested"
    CONFIRMED_STOPPED = "confirmed_stopped"


@dataclass
class OrchestratedTask:
    task_id: str
    goal: str
    route: str
    phase: TaskPhase = TaskPhase.RECEIVED
    phase_history: list[str] = field(default_factory=lambda: [TaskPhase.RECEIVED.value])
    external_network: bool = False
    external_in_flight: bool = False
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    reconciliation_bucket: str | None = None
    result: GatewayResult | None = None
    error_code: str | None = None
    error_detail: str | None = None
    challenge_id: str | None = None
    required_auth_tier: str | None = None
    asyncio_task: asyncio.Task[Any] | None = field(default=None, repr=False)

    def transition(self, next_phase: TaskPhase) -> None:
        self.phase = next_phase
        self.phase_history.append(next_phase.value)
        self.updated_at = time.time()


class TaskOrchestrator:
    """In-house typed conversational state machine coordinating chat workflows."""

    def __init__(self, *, gateway: ModelGateway, redactor: SecretRedactor) -> None:
        self._gateway = gateway
        self._redactor = redactor
        self._lock = threading.Lock()
        self._tasks: dict[str, OrchestratedTask] = {}
        self._outbound_locked = False

    @property
    def outbound_locked(self) -> bool:
        with self._lock:
            return self._outbound_locked

    def lock_outbound(self) -> None:
        with self._lock:
            self._outbound_locked = True

    def unlock_outbound(self) -> None:
        with self._lock:
            self._outbound_locked = False

    def create_queued_task(self, *, goal: str, route: str, external_network: bool = False) -> OrchestratedTask:
        """Create and track a task before execution starts (helpful for queue-purge tests too)."""
        t = OrchestratedTask(
            task_id=f"tsk_{secrets.token_hex(8)}",
            goal=self._redactor.scrub_text(goal),
            route=route,
            external_network=external_network,
        )
        with self._lock:
            self._tasks[t.task_id] = t
        return t

    def get_task(self, task_id: str) -> OrchestratedTask | None:
        with self._lock:
            return self._tasks.get(task_id)

    def list_tasks(self) -> list[OrchestratedTask]:
        with self._lock:
            return list(self._tasks.values())

    async def run_chat(self, req: GatewayRequest) -> OrchestratedTask:
        """Execute a chat request through the full D-07E state machine."""
        user_goal = req.messages[-1].content if req.messages else ""
        is_ext = req.route not in ("local", "auto")
        task = self.create_queued_task(goal=user_goal, route=req.route, external_network=is_ext)
        current_async = asyncio.current_task()
        task.asyncio_task = current_async

        try:
            task.transition(TaskPhase.UNDERSTOOD)
            if self.outbound_locked:
                raise EmergencyHaltedError("Core outbound gate is frozen by Emergency Stop.")

            task.transition(TaskPhase.PLANNING)
            task.transition(TaskPhase.PERMISSION_CHECK)
            if self.outbound_locked:
                raise EmergencyHaltedError("Core outbound gate is frozen by Emergency Stop.")

            task.transition(TaskPhase.EXECUTING)
            if is_ext:
                task.external_in_flight = True

            result = await self._gateway.infer(req)
            task.external_in_flight = False
            task.result = result

            task.transition(TaskPhase.VERIFYING)
            task.transition(TaskPhase.COMPLETED)
            return task

        except asyncio.CancelledError:
            task.transition(TaskPhase.CANCELLATION_REQUESTED)
            if task.external_in_flight:
                task.reconciliation_bucket = "needs_review"
            else:
                task.reconciliation_bucket = "safely_stopped_or_rolled_back"
            task.transition(TaskPhase.CONFIRMED_STOPPED)
            raise
        except AuthorizationRequiredError as auth_err:
            task.external_in_flight = False
            task.error_code = type(auth_err).__name__
            task.error_detail = str(auth_err)
            task.challenge_id = auth_err.challenge_id
            task.required_auth_tier = auth_err.required_auth_tier
            task.transition(TaskPhase.AWAITING_APPROVAL)
            return task
        except (
            EmergencyHaltedError,
            PolicyDeniedError,
            CloudBlockedError,
            RamAdmissionDeniedError,
            ModelGatewayError,
        ) as err:
            task.external_in_flight = False
            task.error_code = type(err).__name__
            task.error_detail = self._redactor.scrub_text(str(err))
            if isinstance(err, EmergencyHaltedError):
                task.reconciliation_bucket = "cancelled_before_start"
                task.transition(TaskPhase.CONFIRMED_STOPPED)
            else:
                task.transition(TaskPhase.FAILED)
            return task
        except Exception as exc:
            task.external_in_flight = False
            task.error_code = type(exc).__name__
            task.error_detail = self._redactor.scrub_text(f"Unexpected runtime failure: {type(exc).__name__}")
            task.transition(TaskPhase.FAILED)
            return task
        finally:
            task.asyncio_task = None

    def apply_halt_to_tasks(self) -> tuple[list[dict[str, str]], list[asyncio.Task[Any]]]:
        """Synchronously lock outbound, cancel queued tasks, and request cancellation on active ones."""
        self.lock_outbound()
        queued_cancelled: list[dict[str, str]] = []
        active_async: list[asyncio.Task[Any]] = []
        with self._lock:
            for t in self._tasks.values():
                if t.phase in (
                    TaskPhase.RECEIVED,
                    TaskPhase.UNDERSTOOD,
                    TaskPhase.PLANNING,
                    TaskPhase.PERMISSION_CHECK,
                    TaskPhase.AWAITING_APPROVAL,
                ):
                    t.transition(TaskPhase.CANCELLATION_REQUESTED)
                    t.reconciliation_bucket = "cancelled_before_start"
                    t.transition(TaskPhase.CONFIRMED_STOPPED)
                    queued_cancelled.append(
                        {"task_id": t.task_id, "goal": t.goal, "status": "cancelled_before_start"}
                    )
                elif t.phase in (TaskPhase.EXECUTING, TaskPhase.VERIFYING):
                    t.transition(TaskPhase.CANCELLATION_REQUESTED)
                    if t.asyncio_task is not None and not t.asyncio_task.done():
                        t.asyncio_task.cancel()
                        active_async.append(t.asyncio_task)
        return queued_cancelled, active_async
