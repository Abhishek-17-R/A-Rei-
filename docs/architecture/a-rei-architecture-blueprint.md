# A-Rei — Consolidated Architecture & Planning Blueprint

> **Document Status:** **ARCHITECTURE PLANNING COMPLETE — ALL CORE DECISIONS CONFIRMED (D-00 through D-10)**  
> **Date:** 18 December 2026  
> **Owner:** Abhishek  
> **Execution Status:** **Planning Only — No Code, Dependencies, or Project Files Initialized (Awaiting Owner Authorization for Phase 0)**  
> **Brand Identity:** *A-Rei — Built from zero. Built to rule.* (`Rebellion · Strategy · Loyalty · Namma Energy`)

---

## 1. Confirmed Decisions Register (`D-00` through `D-10`)

| ID | Domain | Confirmed Specification | Source Document |
| :--- | :--- | :--- | :--- |
| **D-00** | **Product Baseline** | Built from scratch (no cloning/renaming); Windows 11 + Android; 16 GB RAM / Intel iGPU / 512 GB disk hardware reality; ₹0/month initial target; 19–20 GB Windows initial install engineering constraint; Git/GitHub VCS; Antigravity dev-only (zero runtime dependency). | Master Brief |
| **D-01** | **Authority Model** | **Owner-First Authority Model:** `Owner (Abhishek)` → `A-Rei Core (PEP)` → `Agents` → `Plugins` → `Devices`. Core cannot override owner policies; agents/plugins cannot escalate; LLMs cannot override via prompts; central PEP mediates 100% of actions. | [security-architecture.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/security-architecture.md) |
| **D-02** | **Auth & Recovery** | **3-Tier Auth** (Tier 1 Trusted Session, Tier 2 Trusted UI Confirmation, Tier 3 Fresh Step-Up via Windows Hello / Android Biometrics or OS credential fallback) + **Option A: Offline Master Recovery Key** (offline only, never in app storage/auto-cloud; recovery revokes sessions, resets creds, audits, notifies; pairing via trusted device or formal recovery). | [security-architecture.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/security-architecture.md) |
| **D-03** | **Risk Categories** | Impact-, scope-, and uncertainty-based **R1–R4** classification. Fail-upward on uncertainty; agents/plugins can never downgrade risk. | [risk-autonomy-and-estop.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/risk-autonomy-and-estop.md) |
| **D-04** | **Autonomy Policy** | **Levels 0–4:** New capabilities & workspaces default to **Level 2 (Prepare)**; Level 3 requires explicit promotion; Level 4 strictly opt-in per bounded workflow with hard quotas; zero cross-entity permission transfer; R3/R4 always enforced. | [risk-autonomy-and-estop.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/risk-autonomy-and-estop.md) |
| **D-05** | **Emergency Stop** | Out-of-band 6-stage safe halt preserving logs + 4-bucket reconciliation report. Windows hotkey: **`Ctrl + Alt + F12`** (fallback **`Ctrl + Alt + F11`**) with startup conflict detection & owner config, visible tray button, Android equivalent. Resume: Normal → Tier 2; R3/R4 → Tier 3; Anomaly/Compromise → Tier 3 + security checks. | [risk-autonomy-and-estop.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/risk-autonomy-and-estop.md) |
| **D-06** | **Memory & Privacy** | Hybrid Staged Capture (Pending Queue, **30-day expiry**, no silent commits, provenance, deterministic secret scrubbing, non-executable memory); `SQLCipher` + `FTS5` (`sqlite-vec` later) + multi-level key hierarchy; `LOCAL_ONLY` default; system-wide Incognito task cancellation/isolation; 90-day M2 retention, ~1 GB budget, separate audit policy, workspace revocation cascade, persistent **backup deletion tombstones**, minimal audit metadata. | [memory-architecture-and-privacy.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/memory-architecture-and-privacy.md) |
| **D-07** | **Core & UI Stack** | **4-Process Hybrid Topology**; **Python 3.12+ (`FastAPI`/`asyncio`)** + native Windows security bridge; **Tauri v2 + TypeScript** UI; **embedded `llama.cpp`** primary + optional Ollama adapter; in-house typed Task Orchestrator & Model Gateway. | [core-runtime-and-architecture.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/core-runtime-and-architecture.md) |
| **D-08** | **Models & RAM** | **3B–4B `Q4_K_M`** baseline target + benchmarked 1.5B/7B–8B flexibility; `openWakeWord` + `faster-whisper` (`base`/`small` int8) + `Piper` + OCR-first vision & on-demand VLM (independent workers, mic indicators/mute); real-RSS RAM Governor protecting Core/UI/E-Stop; Gemini + OpenAI-compat gateway priority; **mandatory Phase 0 hardware benchmark gate**. | [model-strategy-and-benchmarks.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/model-strategy-and-benchmarks.md) |
| **D-09** | **Android & Sync** | Native **Kotlin + Jetpack Compose** (Keystore, `BiometricPrompt`, encrypted cache, independent auth/UI); **Direct LAN + Tailscale/WireGuard** + established-crypto app-layer E2EE, mutual auth, zero public ports; Windows authoritative hub + selective sync (no Incognito/keys/Recovery Key/raw M2/M4/models); Tombstone-Wins, HLC merge, instant revocation, best-effort offline wipe, honest unconfirmed/queued remote E-Stop. | [android-and-sync-architecture.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/android-and-sync-architecture.md) |
| **D-10** | **Plugins & Roadmap** | Canonical signed plugin manifest (signed ≠ safe), non-executable Skills, optional PEP-mediated MCP; 4 trust states, per-version fresh checks/permission diffs, Job Object ≠ sandbox, AppContainer/Low-Integrity isolation; verified updates + encrypted snapshots + tested DB rollback + external side-effect notice; Phase 6 deferred Self-Dev; `install_root/` vs `user_data/` CI size gates; mandatory Phase 0–6 acceptance gates. | [plugin-packaging-and-roadmap.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/plugin-packaging-and-roadmap.md) |

---

## 2. System Architecture & Process Topology

A-Rei avoids both a fragile single-process monolith and RAM-heavy microservices via a **4-Process Hybrid Local Architecture** on Windows 11 plus the **Android Companion**:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    ANDROID COMPANION (Kotlin / Compose)                 │
│  Keystore · BiometricPrompt · FLAG_SECURE · Encrypted Cache · E-Stop    │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Direct LAN / Tailscale-WireGuard
                                    │ + Established App-Layer E2EE & Mutual Auth
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  PROCESS 2: WINDOWS DESKTOP UI (Tauri v2 + TypeScript + Rust Host)      │
│  Chat · Memory Inspector · Trusted Tier 2 Modals · Tray · E-Stop Hotkey │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Owner-SID ACL Windows Named Pipe
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  PROCESS 1: areid — A-REI CORE DAEMON (Python 3.12+ FastAPI/asyncio)    │
│  • Central Policy Enforcement Point (PEP) & Capability Registry         │
│  • Auth/Session Manager + Windows Security Bridge (DPAPI/Hello/ACL)     │
│  • In-House Task Orchestrator & Intelligence Engine                     │
│  • In-House Model Gateway (Secret Isolation, Privacy Zones, Routing)    │
│  • Agent Manager (Scoped Specialist Profiles)                           │
│  • Memory System (SQLCipher + FTS5 + Key Hierarchy + Tombstones)        │
│  • RAM Governor · Update Manager · Sync Engine · Hash-Chained Audit Log │
└───────────┬─────────────────────────────────────────┬───────────────────┘
            │ Managed Worker Lifecycle                │ Narrow Ticketed RPC
            ▼                                         ▼
┌───────────────────────────────────┐   ┌─────────────────────────────────┐
│  PROCESS 3: LOCAL INFERENCE       │   │  PROCESS 4: ISOLATED WORKERS    │
│  • Embedded llama-server (GGUF)   │   │  • Playwright / Windows UIA     │
│  • Speech (openWakeWord/Whisper/  │   │  • Plugins (Job Object /        │
│    Piper) — independent worker    │   │    AppContainer / Low-Integrity)│
│  • Vision (OCR + on-demand VLM)   │   │  • Phase 6 Self-Dev Worktree    │
└───────────────────────────────────┘   └─────────────────────────────────┘
```

---

## 3. Security, Authentication, Permissions & Emergency Stop

* **Central Policy Enforcement Point (PEP):** Every tool call, agent delegation, plugin invocation, MCP call, and memory mutation passes through the PEP and receives a short-lived scoped **Execution Ticket** after evaluating `(Actor, TrustState, AutonomyLevel, RiskTier R1–R4, Scope, TaintState, AuthTier)`.
* **Taint Tracking:** External inputs (`tainted_external`) prevent automatic execution and escalate risk confirmation; `incognito_tainted` blocks cloud dispatch and memory persistence across all foreground and background actors.
* **Three-Tier Auth & Offline Recovery:**
  * *Tier 1:* Trusted Session (R1 & approved Level 4 R2; voice never elevates above Tier 1).
  * *Tier 2:* Trusted Native UI Confirmation (isolated from chat UI; shows actor, target, risk, consequences).
  * *Tier 3:* Fresh OS Step-Up (`Windows Hello UserConsentVerifier` / `CredUI` fallback; Android `BiometricPrompt` / device PIN; zero caching).
  * *Recovery:* 256-bit Offline Master Recovery Key (offline only; wraps root recovery KEK, never live DB key; revokes all sessions/devices on recovery).
* **Emergency Stop (`E-Stop`):** Out-of-band Windows hotkey (`Ctrl+Alt+F12` primary, `Ctrl+Alt+F11` fallback, startup conflict detection), visible tray/header UI, and Android companion E-Stop (honestly reports unconfirmed + queues if Windows unreachable). Executes a 6-stage safe halt (`0 ms` gate freeze + outbound quarantine → queue purge → `~3 s` cooperative rollback/abort → Job Object termination & LLM abort → audit flush → 4-bucket reconciliation report & Level 0 lock).

---

## 4. Memory, Privacy & Synchronization

* **4-Tier Memory:** `M1` Ephemeral Session → `M2` Episodic History (90-day rolling + manual preserve) → `M3` Approved Long-Term Memory (persists until deleted/superseded) → `M4` Scoped Workspace Index (purged immediately on workspace revocation).
* **Hybrid Staged Capture:** Explicit saves + Pending Approval Queue (**30-day default expiry**, startup sweep, zero auto-commits) + deterministic secret pre-filter + non-executable memory invariant.
* **Encrypted Storage & Deletion Cascade:** `SQLCipher` + `FTS5` (`sqlite-vec` later if justified) protected by a layered OS-wrapped key hierarchy (`ORK → DEKs`). Deletions run `PRAGMA secure_delete = ON`, purge indexes/caches, write opaque **Backup Deletion Tombstones** applied before any backup restore becomes accessible, and log only minimal non-sensitive audit metadata.
* **Cloud & Incognito Isolation:** `LOCAL_ONLY` default for personal/sensitive records; `CLOUD_ALLOWED_REDACTED` minimized and path-scrubbed by Model Gateway; system-wide Incognito pauses/cancels dependent background tasks without affecting unrelated jobs.
* **Cross-Device Sync:** Windows is the authoritative hub; Android selectively syncs approved M3 summaries, active tasks, bounded chat continuity, pending approvals, and tombstones over LAN/Tailscale-WireGuard + established app-layer E2EE. **Tombstone-Wins** resolves deletion conflicts; device revocation rejects keys immediately at the Windows hub (remote wipe treated honestly as best-effort when offline).

---

## 5. Model, Speech & Vision Strategy (16 GB RAM Target)

* **Local Inference:** Embedded `llama.cpp` (`llama-server`) with **3B–4B `Q4_K_M`** baseline target and swappable 1.5B / 7B–8B profiles calibrated by real benchmarks (plus optional external Ollama adapter).
* **Speech & Vision:** Local `openWakeWord`, `faster-whisper` (`base`/`small` int8), `Piper` TTS (with explicit mic permissions, visible listening indicator, and mute control), plus OCR-first Vision with on-demand local or D-06-compliant cloud VLM—each independently manageable.
* **RAM Governor:** Monitors real OS RSS and free system RAM, protects `areid`, Tauri UI, and E-Stop above all workers, performs cooperative cancellation before unloading idle/competing models, and enforces configurable pressure thresholds.
* **Cloud Gateway:** Prioritizes **Google Gemini API** and a **generic OpenAI-compatible adapter** first (extensible to Claude, Kimi, DeepSeek, OAuth), tracking usage, displaying cost/free-tier privacy warnings, and isolating all API keys from frontend/plugins.

---

## 6. Plugin Lifecycle, Packaging & Update Architecture

* **Plugin Lifecycle:** Canonical signed manifest (`arei-plugin.json`/`.toml`), `official` / `community_reviewed` / `unverified` / `revoked` trust states, zero cross-version permission inheritance, fresh per-version signature/vulnerability/permission-diff checks, non-executable declarative Skills, optional PEP-mediated MCP adapter, and immediate worker/schedule blocking on revocation.
* **Execution Isolation:** Distinct **Restricted Subprocess + Job Object** vs **Hardened AppContainer / Low-Integrity + Job Object** profiles with least-privilege FS/network/process scopes and zero vault/policy/PEP access.
* **Updates & Phase 6 Self-Dev:** Signature/hash-verified owner-approved updates with encrypted pre-update snapshots, tested DB migration rollback, and explicit external side-effect limitations. Self-development deferred strictly to Phase 6 inside an isolated zero-secret worktree gated by security review, tests, and Tier 3 Owner Approval.
* **Packaging Constraint (`19–20 GB`):** Clean separation of `install_root/` vs `user_data/`, separate reporting of compressed download vs installed footprint, CPU-only `uv` lockfile CI gates, and honest reporting + alternative proposals if real measurements exceed 19–20 GB.

---

## 7. Phase 0–6 Development Roadmap & Mandatory Gates

Progression strictly stops at any failed acceptance gate until resolved and retested:

1. **Phase 0 *(Mandatory Prerequisite Gate)*:** Repo/CI skeleton + real-hardware benchmarks (CPU/RAM/latency/quality/speech/vision/thermals/concurrency) + `SQLCipher`/CPU-only dependency check + `install_root/` size baseline + `Ctrl+Alt+F12` conflict check + Tailscale/provider checks.
2. **Phase 1:** `areid` Core daemon, Named Pipe ACL, DPAPI/Windows Hello bridge, hash-chained audit log, Model Gateway (`llama.cpp` + Gemini + OpenAI-compat), Tauri v2 desktop chat + E-Stop.
3. **Phase 2:** M1–M4 `SQLCipher`+`FTS5` memory, key hierarchy, staged capture + 30-day expiry, Incognito isolation, Tombstone backup/restore, Autonomy Levels 0–4 + Level 2 workspace defaults, basic local tools.
4. **Phase 3:** Independent Speech (`openWakeWord`/`faster-whisper`/`Piper`) & OCR-first Vision workers + real-RSS RAM Governor stress-tested on 16 GB RAM.
5. **Phase 4:** Scoped Playwright & verified Windows UI automation, isolated Specialist Agents, declarative Skills layer, taint-escalation tests, full 6-stage E-Stop + 4-bucket reconciliation.
6. **Phase 5:** Native Kotlin Android Companion, Keystore/`BiometricPrompt`, QR/SAS + Tier 3 pairing, LAN/Tailscale+E2EE selective sync, Tombstone-Wins, remote approvals, honest unreachable E-Stop queue.
7. **Phase 6 *(Deferred Until Security Prerequisites Validated)*:** Canonical Plugin SDK, AppContainer/Low-Integrity isolation, optional MCP adapter, signed Update Manager + DB rollback, isolated Self-Dev pipeline, clean 19–20 GB packaging audit.

---

## 8. Outstanding Risks, Assumptions & Phase 0 Validations

### Key Assumptions
* Windows 11 / Android OS kernels, TPM 2.0 / Keystore hardware, and vendor patches are intact.
* Owner maintains OS lock-screen discipline and safeguards the Offline Master Recovery Key offline.
* Cloud providers' free tiers remain subject to changing rate limits and terms (no assumed unlimited free API access).

### Top Risks Requiring Active Engineering Mitigation
1. **16 GB RAM Contention / Thermal Throttling:** Managed via RAM Governor real-RSS limits, on-demand worker unloading, and Phase 0 concurrent thermal stress tests.
2. **Indirect Prompt Injection → Tool Escalation:** Mitigated via deterministic PEP outside LLM control, `tainted_external` escalation, and isolated native Tier 2/3 modals.
3. **19–20 GB Footprint Creep:** Controlled via CPU-only lockfile CI checks and explicit `install_root/` measurement—reported honestly if exceeded.
4. **Windows Hotkey & Native Bridge Quirks:** Intel Graphics `Ctrl+Alt+F12` contention and `SQLCipher`+`sqlite-vec` Windows packaging verified upfront in Phase 0.

### Pre-Implementation Technical Validations (Executed First in Phase 0)
* **`V-01`:** Real-hardware `llama.cpp` benchmarks (CPU `AVX2` vs Intel iGPU `Vulkan`/`OpenVINO`) across 1.5B, 3B–4B, and 7B–8B models.
* **`V-02`:** `faster-whisper` (`base`/`small` int8), `openWakeWord`, `Piper`, and local OCR latency/RSS benchmarks.
* **`V-03`:** Windows `SQLCipher` + `FTS5` (+ `sqlite-vec`) wheel compatibility and CPU-only `uv` dependency lock.
* **`V-04`:** Clean `install_root/` disk footprint + compressed download measurement.
* **`V-05`:** Startup hotkey check for `Ctrl+Alt+F12` / `Ctrl+Alt+F11` and Windows Hello availability check.
* **`V-06`:** Current Tailscale free-tier limits and cloud provider free-tier API terms/quotas check.
