# A-Rei — Phase 1 Milestone M1.4: Core Daemon (`areid`), Orchestrator & Emergency Stop

> **Status:** **M1.4 COMPLETE (PENDING FINAL VERIFICATION RUN)**  
> **Date:** 22 December 2026  
> **Scope:** Strictly `M1.4` (`core/src/arei_core/runtime/` + `asgi_pipe.py` session revocation wiring): typed Task Orchestrator, 6-stage Emergency Stop controller with 4-bucket reconciliation, shared Named Pipe session revocation, and `areid` FastAPI daemon entrypoint.

---

## 1. Orchestrator State Machine (`orchestrator.py`)

Implements the typed `D-07E` workflow:
`received -> understood -> planning -> permission_check -> executing -> verifying -> completed | failed | awaiting_approval | cancellation_requested | confirmed_stopped`

---

## 2. Out-of-Band Emergency Stop & Honest State Separation (`estop.py`)

* **`T = 0 ms` Gate Freeze (`trigger_immediate`):** Synchronously switches PEP to `EMERGENCY_HALTED`, locks orchestrator outbound dispatch, revokes active sessions across `SessionRegistry` (immediately terminating active Named Pipe sessions on next frame), cancels queued tasks, and sends `cancellation_requested` to active tasks and `LlamaServerManager`.
* **Distinct Stop States:** Explicitly reports `estop_phase = CANCELLATION_REQUESTED` (`confirmed_stopped = False`) until `finalize()` confirms worker termination/rollback, then transitions to `CONFIRMED_STOPPED`.
* **4-Bucket Reconciliation Report:** Categorizes every affected task into `cancelled_before_start`, `safely_stopped_or_rolled_back`, `completed_before_halt`, and `needs_review` (for external in-flight HTTP calls dispatched prior to freeze).
* **D-05 Resume Lock:** Keeps autonomy at `L0` until owner satisfies Tier 2 UI confirmation (normal halt) or Tier 3 Fresh Step-Up + SQLCipher `verify_chain()` integrity verification (halt during `R3`/`R4` or security anomaly).
