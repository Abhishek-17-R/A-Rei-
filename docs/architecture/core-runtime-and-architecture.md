# A-Rei — Core Runtime, Process Topology & Windows UI Architecture

> **Document Status:** **CONFIRMED BY OWNER (18 December 2026)** — Covers Decisions **D-07A through D-07E**  
> **Last Updated:** 18 December 2026  
> **Planning Disclaimer:** All performance, memory, and storage figures are engineering targets requiring empirical validation via real hardware benchmarks—not guarantees.

---

## 1. Confirmed Architectural Decisions (D-07A – D-07E)

### D-07A — 4-Process Hybrid Topology (**CONFIRMED**)
A-Rei avoids both a fragile single-process monolith and RAM-heavy microservice sprawl by adopting a **4-process local topology** on Windows 11 (plus the Android companion):

1. **`areid` (A-Rei Core Daemon):** Central backend process hosting the Policy Enforcement Point (PEP), Authentication/Session manager, Task Orchestrator, Model Gateway, Memory System (`SQLCipher`), Agent Manager, Audit Log, Update Manager, and Sync Engine.
2. **Windows Desktop UI Process (`Tauri v2`):** Dedicated client shell hosting the chat/workspace UI, Memory Inspector, non-spoofable Tier 2 confirmation modals, system-tray control, and global E-Stop hotkey listener (`Ctrl + Alt + F12` / `Ctrl + Alt + F11`).
3. **On-Demand Local Inference Worker(s):** Managed child processes (`llama-server`, speech, and optional vision workers) spawned and unloaded dynamically by Core's RAM Governor so memory can be reclaimed immediately or terminated cleanly on Emergency Stop.
4. **Isolated Execution & Plugin Workers:** Ephemeral or Job-Object / AppContainer-confined subprocesses for Playwright browser automation, Windows UI automation, high-risk plugins, and Phase 6 isolated self-development.

### D-07B — Core Backend Runtime (**CONFIRMED**)
* **Stack:** **Python 3.12+** (`FastAPI` / `asyncio`) paired with a **focused native Windows security bridge** (`WinRT` / `ctypes` / minimal native helper) for Windows Hello (`UserConsentVerifier`), `CredUI`, DPAPI/CNG key wrapping, Owner-SID Named Pipe DACLs, and Windows Job Objects / AppContainer confinement.
* **Packaging Discipline:** Single shared Python runtime environment (CPU-only ML wheels—zero CUDA bloat, zero duplicate virtual environments) to stay within the **19–20 GB target** installation budget.

### D-07C — Windows Desktop UI Stack (**CONFIRMED**)
* **Stack:** **Tauri v2 + TypeScript** (thin Rust native host + WebView2 UI).
* **Security & Operational Role:**
  * Communicates with `areid` exclusively over an authenticated, **Owner-SID ACL-restricted Windows Named Pipe** (`\\.\pipe\arei-core-<sid>`), avoiding unauthenticated localhost TCP exposure.
  * Rust host manages startup **global hotkey conflict detection**, visible system-tray Emergency Stop, and native OS dialog triggers.
  * Keeps UI lifecycle independent of Python runtime upgrades and avoids heavy Qt/Electron footprints.

### D-07D — Local Inference Runtime (**CONFIRMED**)
* **Primary Runtime:** Embedded **`llama.cpp` (`llama-server`)** managed directly by A-Rei Core for strict control over `--ctx-size`, thread affinity, RAM unloading, disk accounting, and instant E-Stop termination.
* **Optional External Support:** Optional **Ollama adapter** in the Model Gateway for owners who already run Ollama externally (not bundled as a mandatory dependency).

### D-07E — Task Orchestrator & Model Gateway (**CONFIRMED**)
* **Task Orchestrator:** **In-house typed state machine** enforcing `received → understood → planning → permission_check → executing → verifying → completed / failed / awaiting_approval`, taint tracking (`tainted_external`, `incognito_tainted`), Level 2/3/4 rules, and 4-bucket E-Stop reconciliation.
* **Model Gateway:** **In-house provider adapter layer** enforcing `LOCAL_ONLY` / Incognito hard-blocks, secret redaction before dispatch, API-key and official OAuth isolation, rate-limit tracking, and intelligent local/cloud routing.

---

## 2. Preserved Cross-Cutting Security & Privacy Invariants

All previously confirmed decisions remain strictly enforced across this runtime architecture:
* **D-01 (Owner-First Authority):** Central PEP in `areid` mediates every action; no agent, plugin, or LLM can elevate authority or mutate policies.
* **D-02 (Tiered Auth & Offline Recovery):** Tier 1–3 auth + Option A Offline Master Recovery Key (offline only, non-DB key).
* **D-03 / D-04 / D-05:** Context-aware R1–R4 classification, Level 2 default for new capabilities/workspaces, zero cross-entity permission transfer, 6-stage E-Stop + 3-tier resume rules.
* **D-06 (Memory & Privacy):** Hybrid Staged Capture (30-day candidate expiry), `SQLCipher` + `FTS5` key hierarchy, `LOCAL_ONLY` default, system-wide Incognito isolation, persistent backup deletion tombstones, minimal audit metadata.
