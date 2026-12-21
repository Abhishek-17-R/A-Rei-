# A-Rei — Phase 1 Execution Plan (*Core Spine, Security Foundation & Desktop Chat*)

> **Status:** **PLAN UPDATED WITH OWNER CLARIFICATIONS — AWAITING M1.0 TOOLCHAIN APPROVAL**  
> **Baseline:** Commit `3912d29` (`main`) · Phase 0 Status: **`CONDITIONAL PASS`** (`V-02`, `V-04` preserved conditional)  
> **Master Blueprint:** [docs/architecture/a-rei-architecture-blueprint.md](../architecture/a-rei-architecture-blueprint.md)  
> **Strict Rule:** Do not implement Phase 2–6 capabilities early. Preserve all confirmed decisions `D-00` through `D-10`.

---

## 1. Phase 1 Scope & Strict Boundaries

### In Scope (Phase 1 Only)
* **`areid` Core Daemon (`core/`, Python 3.12+ `FastAPI`/`asyncio`):** Central PEP (`R1–R4` deterministic risk classifier, `ExecutionTicket` minting), Tier 1–3 Auth, `ORK → DEK_audit` key hierarchy + Offline Master Recovery Key onboarding ceremony, `sqlcipher3-wheels` tamper-evident Audit Log, Secret Redaction Filter, real-RSS RAM Governor, In-House Model Gateway (`llama-server` `3B Q4_K_M` baseline + optional `1.5B` & optional Vulkan toggle + Google Gemini API + OpenAI-compatible adapter), conversational Task Orchestrator, and out-of-band Emergency Stop controller.
* **Windows Security Bridge (`core/.../windows_bridge/`):** Owner-SID DACL Windows Named Pipe (`\\.\pipe\arei-core-<sid>`) with Named Pipe-to-ASGI transport, DPAPI/Credential Manager vault, `UserConsentVerifier` (Windows Hello) + `CredUI` fallback, Job Objects, and Win32 hotkey probe.
* **Windows Desktop UI (`apps/desktop/`, Tauri v2 + `React + TypeScript + Vite`):** Authenticated Named Pipe client, text chat workspace, provider/API-key onboarding, isolated native Tier 2 confirmation modal, first-run Offline Recovery Key ceremony UI, visible tray + header E-Stop, and Rust global hotkey listener (`Ctrl+Alt+F12` primary / `Ctrl+Alt+F11` fallback + startup conflict banner).

### Explicitly Out of Scope (Deferred to Phases 2–6)
* M1–M4 long-term memory capture, Pending Approval Queue (30-day expiry), workspace file/dev tools, backup/restore tombstones (**Phase 2**).
* Voice (`openWakeWord`, `faster-whisper`, `Piper`), OCR/local VLM benchmarking (**Phase 3**).
* Playwright browser control, Windows UI Automation, Specialist Agents, declarative Skills (**Phase 4**).
* Kotlin Android companion & Tailscale/WireGuard E2EE sync (**Phase 5**).
* Plugin SDK, AppContainer sandboxes, MCP adapter, Update Manager, Self-Development (**Phase 6**).

---

## 2. Milestones, Security Clarifications & Acceptance Criteria

### **M1.0 — Windows Toolchain Setup & Project Scaffolding**
* **Scope:** Install **Rust (`rustup`, `stable-x86_64-pc-windows-msvc`)**, **MSVC C++ Build Tools + Windows 10/11 SDK** (if missing), verify **WebView2** runtime, scaffold `core/`, `apps/desktop/`, `tests/`, and `packaging/`, and lock Phase 1 CPU-only Python 3.12 dependencies (`sqlcipher3-wheels==0.5.7`, zero CUDA/`torch`).
* **Acceptance Criteria:**
  * `rustc --version`, `cargo --version`, and `cargo check` pass on minimal Tauri v2 shell.
  * `core` Python 3.12 venv passes `pip check` with **0** CUDA/`torch`/`nvidia` wheels.

### **M1.1 — Native Windows Security Bridge & Named Pipe-to-ASGI Transport**
* **Scope & Mandatory Clarifications:**
  1. **Early Transport Validation:** Prototype and verify the **Windows Named Pipe-to-ASGI transport** before building routes/UI over it.
  2. **Authenticated Named Pipe Protocol:**
     * Explicit Windows **Owner-SID DACL** on `\\.\pipe\arei-core-<sid>` (zero open localhost TCP ports).
     * **Authenticated handshake** (mutual challenge-response over per-launch/vaulted shared secret).
     * **Process identity validation** (`GetNamedPipeClientProcessId` + executable/PID verification against expected desktop host).
     * **Replay protection** (monotonic request counter / single-use nonce + bounded timestamp window).
     * **Session expiry** (Tier 1 configurable TTL + inactivity lock) and **per-request authorization** on every call.
  3. **Windows Hello Distinction:** Explicitly separate **(a) API/hardware availability** (`CheckAvailabilityAsync`), **(b) actual owner enrollment/readiness** (`Available` vs `NotConfiguredForUser` / `DeviceNotPresent` / `DisabledByPolicy` → `CredUI` fallback), and **(c) verified user authentication** (`Verified` vs `Canceled` / `RetriesExhausted` / `DeviceBusy`).
* **Tests & Acceptance Criteria:**
  * Automated security tests prove unauthenticated clients, wrong handshake secrets, replayed nonces, expired sessions, and unexpected client PIDs are rejected deterministically.
  * DPAPI store/retrieve/delete roundtrip passes without plaintext disk writes.
  * Windows Hello availability vs enrollment vs verification states are cleanly tested and logged.

### **M1.2 — Central PEP, Audit Integrity, Key Hierarchy & Recovery Onboarding**
* **Scope & Mandatory Clarifications:**
  1. **Central PEP:** Deterministic `R1–R4` classifier, `ExecutionTicket` minting, zero LLM risk override.
  2. **Full-Chain Audit Integrity & Honest Threat Boundary:**
     * Monotonic `seq` (`0..N`) + `SHA-256(prev_hash || canonical_payload)` + **external tail checkpoint (`seq`, `tail_hash`, HMAC)** stored separately in DPAPI-protected vault so **full-chain reconstruction**, **mid-chain tampering**, **reordering**, **row deletion**, and **end-of-log truncation** are all detected deterministically at startup.
     * *Documented Limitation:* Hash chaining + local DPAPI-protected tail checkpoints detect corruption and partial database tampering, **but cannot protect against an attacker who already holds full Owner-level Windows OS control and can rewrite both the SQLCipher DB and DPAPI vault simultaneously.**
  3. **Recovery-Key Onboarding Ceremony:**
     * CSPRNG 256-bit Offline Master Recovery Key generated once, **displayed securely one time**, never persisted in DB/config/logs/prompts.
     * Explicit owner acknowledgment of offline handling (zero auto-cloud upload).
     * **Mandatory recovery verification step** before completing onboarding: owner re-enters confirmation checkwords/checksum and Core runs a live dry-run unwrap check (`KEK_recovery → ORK`) to prove recovery actually works.
  4. **Secret Redaction Filter:** Deterministic scrubber applied before audit writes, runtime logs, error traces, and LLM dispatch.
* **Tests & Acceptance Criteria:**
  * Tamper suite detects row edit, row deletion, row reordering, and tail truncation (`100%` caught).
  * Recovery ceremony test confirms wrong words fail, verified words unwrap `ORK`, and recovery key bytes never appear in DB, logs, or memory dumps.
  * PEP negative tests confirm simulated LLM/prompt downgrade (`R4 → R1`) or un-ticketed calls fail unconditionally.

### **M1.3 — Real-RSS RAM Governor, `llama-server` & In-House Model Gateway**
* **Scope & Mandatory Clarifications:**
  1. **Admission Policy:** Must read **measured peak model RSS**, **configurable headroom** (`critical_free_ram_reserve = 1.50 GiB` + `core_ui_runtime_headroom = 0.50 GiB` provisional), and perform a **fresh `available_ram` OS check immediately before loading**—rejecting unsafe loads deterministically (`7B` disabled by default on 16 GB laptop; `3B` requires provisional `~5.30 GiB` / `~4.80 GiB` post-Core; `1.5B` `~3.65 GiB`).
  2. **Safe Unloading:** Cooperative safe cancellation + idle TTL unload (`300–600 s`) + pressure unload (`<1.50 GiB` or `>=92%` used).
  3. **Model Gateway:** Embedded `llama-server` (`3B Q4_K_M` CPU default, optional `1.5B` & optional Vulkan toggle) + **Google Gemini API** + **OpenAI-compatible adapter**, transport-edge key injection, `LOCAL_ONLY` / `Incognito` hard-blocks, token/cost logging, and free-tier data-privacy warning.
* **Tests & Acceptance Criteria:**
  * Fresh-RAM admission tests reject `7B` by default and reject `3B` when available RAM is below configured threshold.
  * Incognito / `LOCAL_ONLY` test confirms `0` outbound HTTP requests reach cloud adapters.
  * Secret isolation test confirms provider keys never enter prompts, UI state, or logs.

### **M1.4 — Core Daemon (`areid`), Phase 1 Orchestrator & Emergency Stop**
* **Scope & Mandatory Clarifications:**
  1. **Orchestrator:** Conversational state machine (`received → understood → planning → permission_check → executing → verifying → completed/failed/awaiting_approval`).
  2. **Honest E-Stop Timing & State Separation:**
     * **`0 ms` (immediate)** applies **only** to initiating the logical **PEP gate freeze** (`system_state = EMERGENCY_HALTED`, rejecting new actions and locking outbound requests).
     * Active inference/tasks report **`cancellation_requested`** and **`confirmed_stopped`** as distinct states in Core, audit logs, and UI—never claiming stopped until the `llama-server` / worker process actually terminates or reaches a verified safe boundary.
     * In-flight operations reconcile into the 4-bucket report (`Cancelled Before Start`, `Safely Stopped / Rolled Back`, `Completed Before Halt`, `Could Not Be Safely Interrupted / Needs Review`), followed by Level 0 lock and Tier 2 / Tier 3 resume rules (**D-05**).
* **Tests & Acceptance Criteria:**
  * Mid-inference E-Stop test verifies immediate PEP freeze, distinct `cancellation_requested` → `confirmed_stopped` state transitions, Level 0 lock enforcement, and Tier 2/3 resume gating.

### **M1.5 — Tauri v2 Desktop UI (`React + TypeScript + Vite`) & Trusted Modals**
* **Scope:** Chat workspace, honest RAM-rejection & free-tier privacy banners, isolated native **Tier 2 Confirmation Modal**, Provider/API-key onboarding (direct to Core vault, zero WebView persistence), first-run Offline Recovery Key onboarding UI, system-tray + header E-Stop showing distinct `cancellation_requested` vs `confirmed_stopped` states + 4-bucket reconciliation report, and Rust global hotkey (`Ctrl+Alt+F12` / `Ctrl+Alt+F11`) with startup conflict banner.
* **Tests & Acceptance Criteria:**
  * `npm run build` / `tsc --noEmit` + `cargo test` pass cleanly.
  * Live E2E desktop check: local `3B` chat, Tier 2 modal roundtrip, Tier 3 Windows Hello step-up, E-Stop hotkey trigger & resume, zero secrets in WebView storage.

### **M1.6 — Phase 1 Packaging Audit, Security Regression & Exit Gate**
* **Scope:** Clean packaging measurement (`install_root/` vs compressed artifact size, excluding `user_data/`) including compiled Tauri v2, Python 3.12 runtime, `llama-server`, `3B Q4_K_M`, DB/log/update reserves against the **19–20 GB constraint**, plus full Phase 1 test suite execution.
* **Tests & Acceptance Criteria:**
  * All `M1.0`–`M1.5` automated & manual tests pass with documented evidence.
  * Measured Phase 1 footprint reported honestly (`compressed` vs `installed`) within remaining 19–20 GB budget headroom.

---

## 3. Risks & Mitigations
1. **Named Pipe ↔ FastAPI ASGI friction:** Validated upfront in `M1.1` before building endpoints/UI.
2. **Rust / MSVC toolchain footprint on `C:\`:** Pre-checked before `M1.0` installation (`40.18 GiB` currently free).
3. **16 GB RAM contention during `M1.5`:** Enforced honestly by RAM Governor admission checks (`~5.30 / ~4.80 GiB` provisional for `3B`).
4. **Windows Hello enrollment edge cases:** Explicit distinction between API availability, owner enrollment, and live verification prevents false security assumptions.
