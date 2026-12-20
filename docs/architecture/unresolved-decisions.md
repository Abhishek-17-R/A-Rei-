# A-Rei — Unresolved Decisions Register

> **Document Status:** Living Decision Tracker (Phase 0 Validations Recorded — Ready for Owner Phase 1 Gate Review)  
> **Last Updated:** 19 December 2026

---

## 1. Confirmed Decisions (Locked)

| ID | Topic | Confirmed Decision |
| :--- | :--- | :--- |
| **D-00** | **Product & Architecture Baseline** | Built from scratch; Windows 11 + Android; hybrid modular Core + isolated workers; hybrid local + cloud AI; ₹0/month initial target; 19–20 GB Windows initial install target; 16 GB RAM / Intel iGPU hardware baseline; canonical A-Rei plugin interface (MCP optional); Antigravity dev-only; Git/GitHub version control; owner approval for updates & self-development. |
| **D-01** | **Authority Model** | **Owner-First Authority Model:** Owner (Abhishek) → A-Rei Core (PEP) → Agents → Plugins → Devices, governed by the 6/7 non-negotiable invariants. |
| **D-02** | **Authentication & Recovery** | **OFFICIALLY CONFIRMED:** **3-Tier Auth** (Tier 1 Trusted Session, Tier 2 Trusted UI Confirmation, Tier 3 Fresh Step-Up via Windows Hello / Android Biometrics or OS-protected device credentials) + **Option A: Offline Master Recovery Key** (remains offline, never in ordinary app storage or auto-uploaded to cloud; recovery revokes existing sessions, allows credential reset, generates an audit record, and notifies owner; new device pairing requires existing trusted device approval or secure recovery). |
| **D-03** | **Action Risk Categories (R1–R4)** | **OFFICIALLY CONFIRMED:** Context-, impact-, scope-, and uncertainty-based R1–R4 classification (R1 read-only/harmless; R2 reversible in authorized workspaces; R3 external comms/installs/significant mods; R4 financial/security/credential/irreversible high-impact). Fail-upward on uncertainty; agents/plugins cannot downgrade risk. See [risk-autonomy-and-estop.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/risk-autonomy-and-estop.md). |
| **D-04** | **Autonomy Defaults (Levels 0–4)** | **OFFICIALLY CONFIRMED:** All newly enabled capabilities and workspaces start at **Level 2 (Prepare)**; **Level 3** requires explicit owner authorization; **Level 4** is strictly opt-in per individual bounded workflow with hard quotas; permissions never auto-transfer across plugins, agents, or workspaces; R3/R4 remain enforced at Level 4. |
| **D-05** | **Emergency Stop (E-Stop) & Resume** | **OFFICIALLY CONFIRMED:** Out-of-band safe 6-stage halt preserving logs & producing a 4-bucket reconciliation report. Windows hotkey: **Primary `Ctrl + Alt + F12` / Fallback `Ctrl + Alt + F11`** with startup conflict detection & owner config, plus visible system-tray control and Android equivalent. Resume: Normal halt → **Tier 2**; R3/R4 halt → **Tier 3**; Security anomaly/suspected compromise → **Tier 3 + mandatory security checks**. |
| **D-06** | **Memory Architecture & Privacy Policy** | **OFFICIALLY CONFIRMED:** Hybrid Staged Capture (Pending Approval Queue, **30-day default candidate expiry**, no silent commits, provenance, secret pre-filter, non-executable memory); `SQLCipher` + `FTS5` (`sqlite-vec` later) with OS-protected key hierarchy (Offline Recovery Key never used as DB key); `LOCAL_ONLY` default + system-wide Incognito isolation (pauses/cancels dependent background tasks without affecting unrelated jobs); 90-day M2 retention, ~1 GB budget, separate audit log retention, workspace revocation cascade, persistent **backup deletion tombstones** applied before restore access, and minimal audit metadata (no deleted private text). See [memory-architecture-and-privacy.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/memory-architecture-and-privacy.md). |
| **D-07** | **Core Runtime, Topology & Windows UI** | **OFFICIALLY CONFIRMED:** **D-07A** 4-Process Hybrid Topology; **D-07B** Python 3.12+ (`FastAPI`/`asyncio`) + native Windows security bridge; **D-07C** Tauri v2 + TypeScript; **D-07D** Embedded `llama.cpp` primary + optional external Ollama adapter; **D-07E** In-house typed Task Orchestrator & in-house Model Gateway. Estimates treated as targets requiring real benchmarks. See [core-runtime-and-architecture.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/core-runtime-and-architecture.md). |
| **D-08** | **Model Strategy, RAM Governor & Benchmarks** | **OFFICIALLY CONFIRMED:** **D-08A** 3B–4B `Q4_K_M` baseline target + benchmarked 1.5B/7B–8B flexibility; **D-08B** `openWakeWord` + `faster-whisper` (`base`/`small` int8) + `Piper` + OCR-first vision & on-demand VLM (independent workers, mic privacy controls, D-06 cloud image rules); **D-08C** RAM Governor monitoring real OS RSS protecting Core/UI/E-Stop with safe cancellation; **D-08D** Gemini API + OpenAI-compatible gateway priority (extensible, isolated keys, usage/cost warnings); **D-08E** Mandatory Phase 0 hardware benchmark gate (CPU/RAM, latency, quality, speech, vision, thermals, concurrency). See [model-strategy-and-benchmarks.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/model-strategy-and-benchmarks.md). |
| **D-09** | **Android Companion & Cross-Device Sync** | **OFFICIALLY CONFIRMED:** **D-09A** Native Kotlin + Jetpack Compose, Android Keystore, `BiometricPrompt`, encrypted cache, independent auth/UI; **D-09B** Hybrid Direct LAN + Tailscale/WireGuard (verify free-tier limits), established-crypto app-layer E2EE, mutual auth, zero public ports, confirmed remote execution; **D-09C** Windows authoritative hub + selective E2EE sync (never Incognito, keys, Recovery Key, raw M2/M4, models); **D-09D** Tombstone-Wins, HLC merge, owner M3 conflict resolution, immediate hub revocation, best-effort offline wipe, auditable events; **D-09E** Explicit-trigger mobile scope + honest unconfirmed/queued E-Stop when Windows unreachable. See [android-and-sync-architecture.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/android-and-sync-architecture.md). |
| **D-10** | **Plugins, Packaging & Roadmap** | **OFFICIALLY CONFIRMED:** **D-10A** Canonical plugin manifest + verified publisher/signature/digest (signed ≠ safe), declarative Skills (no new perms/code), optional PEP-mediated MCP, versioned SDK; **D-10B** 4 trust states, per-version fresh checks/permission-diff, Job Object ≠ sandbox, distinct AppContainer/Low-Integrity testing, zero vault/policy access, immediate revocation; **D-10C** Signed/verified owner-approved updates, encrypted snapshots, tested DB migration rollback, external side-effect notice, Phase 6 deferred Self-Dev (no prod creds/PEP bypass, Tier 3 gate); **D-10D** `install_root/` vs `user_data/` split, compressed vs installed size reporting, CPU-only CI gates, honest 19–20 GB reporting; **D-10E** Mandatory Phase 0 gate + documented Phase 0–6 acceptance gates. See [plugin-packaging-and-roadmap.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/plugin-packaging-and-roadmap.md). |

---

## 2. Under Active Review — None (All Core Architecture Decisions D-01–D-10 Confirmed)

All foundational architectural decisions (**D-01 through D-10**) are locked in [a-rei-architecture-blueprint.md](file:///C:/Users/abhis.YOGITHARAVI/.gemini/antigravity/brain/2bec890f-8edd-40a1-9b5c-de07ac6f9004/a-rei-architecture-blueprint.md).

---

## 3. Phase 0 Technical Validation Outcomes (`V-01` through `V-06`) — **ACCEPTED AS CONDITIONAL PASS**

All Phase 0 empirical validations have been executed on the target Windows 11 laptop (`13th Gen i5-1335U`, `15.69 GiB RAM`, `Intel Iris Xe`) and accepted by the Owner as **CONDITIONAL PASS** on 19 December 2026. Full measured evidence and reproducibility instructions are in `C:\Projects\A-Rei\docs\phase0\phase0-report.md`.

* **Approved Baseline Local-Model Candidate:** **`3B Q4_K_M`** (`Qwen2.5-3B-Instruct-Q4_K_M`), subject to configurable RAM Governor admission (`Required Available RAM >= Measured Peak Model RSS + Critical Free-RAM Reserve + Core/UI/Runtime Headroom`; **provisional**: `~5.30 GiB` for `3B` / `~4.80 GiB` post-Core load, `~3.65 GiB` for `1.5B`, `critical_free_ram_unload_gib = 1.50 GiB` / `>=92%` used, `5–10 min` idle TTL — all provisional until validated under realistic workloads). **`7B` is disabled by default** on the 16 GB laptop (`7.20 GiB` peak RSS requires `~9.20 GiB` available under this formula). Governor rejects unsafe loads and supports safe cancellation/unloading under memory pressure. **Vulkan (`Intel Iris Xe`)** remains optional pending stability and cold-start (`20.74 s`) evaluation.
* **Deterministic PEP Invariant Reinforced:** LLM outputs must never independently authorize or downgrade action risk; Core PEP remains sole authority for `R1–R4` classification.
* **Phase 1 Toolchain Prerequisite:** Install **Rust (`rustup` / `rustc` / `cargo`) + MSVC C++ Build Tools + Windows SDK** before Tauri v2 development.

| ID | Validation Executed in Phase 0 | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **V-01** | `llama.cpp b13465` benchmarks (`1.5B`, `3B` CPU/Vulkan, `7B` CPU) | `3B Q4_K_M` approved as baseline candidate (`11.4–13.4 tok/s` CPU, `15.3–15.4 tok/s` warm Vulkan optional; `3.21–3.28 GiB` RSS). `7B` (`7.20 GiB` RSS / `96.2%` RAM) disabled by default on 16 GB laptop. | **PASS** |
| **V-02** | Speech (`Piper`, `faster-whisper`, `openWakeWord`), Vision/OCR & Concurrent Stress | Speech/OCR + concurrent `3B` (`3.59 GiB` AI RSS) passed with `av>=11,<16` pin. **Preserved Conditional:** Local VLM benchmark deferred to Phase 3; `RapidOCR` whitespace merging on tight dark monospace text retained as open technical issue. | **CONDITIONAL PASS** |
| **V-03** | `SQLCipher` + `FTS5` + `sqlite-vec` + CPU-only `Python 3.12` deps | `sqlcipher3-binary` lacks Windows wheels; **`sqlcipher3-wheels 0.5.7`** + `FTS5` + **`sqlite-vec v0.1.9`** passed. `56` CPU-only packages (`0` CUDA/torch) locked in `requirements-phase0.lock.txt`. | **PASS (with fixes)** |
| **V-04** | Clean Phase 0 footprint vs 19–20 GB constraint | Measured Phase 0 stack = **`3.508 GiB` (`3.77 GB`)**; projected full `install_root/` ~10.5–13.5 GB. **Preserved Conditional:** 19–20 GB target remains a measured acceptance gate including final Tauri v2 & Playwright Chromium components. | **CONDITIONAL PASS** |
| **V-05** | E-Stop hotkey (`Ctrl+Alt+F12` / `F11`) & Windows DPAPI | Both `Ctrl+Alt+F12` and `Ctrl+Alt+F11` **`AVAILABLE`** via `RegisterHotKey`; DPAPI roundtrip `True`. | **PASS** |
| **V-06** | Windows Hello, Tailscale free tier & Gemini API terms | Windows Hello **`Available`**. Tailscale Personal Free = `\$0` (6 users, unlimited personal devices; CLI not installed yet). Gemini Free Tier may log/use prompts for training. | **PASS** |

---

## 4. Intentionally Postponed (Out of Initial Scope)

* Public community plugin marketplace server infrastructure & third-party developer signing PKI.
* Continuous multi-frame video understanding pipeline.
* Full-duplex voice barge-in / interruption tuning.
* Controlled self-development workflow automation (Phase 6).
* Final brand visual identity kit (final logo, typography, icon set).
