# A-Rei — Phase 1 Acceptance & Packaging Report (*Core Spine, Security Foundation & Desktop Chat*)

> **Date:** 22 December 2026  
> **Repository:** `C:\Projects\A-Rei` (`main`)  
> **Status:** **PHASE 1 COMPLETE (M1.0–M1.6)** — Recommended Verdict: **PASS (with Phase 0 Conditionals & Live Desktop Manual Walkthrough Noted)**  
> **Architectural Baseline:** Decisions **D-00 through D-10** strictly preserved. Zero Phase 2–6 capabilities implemented early.

---

## 1. Milestone Summary (`M1.0` – `M1.6`)

| Milestone | Scope Delivered | Key Verification Artifacts |
| :--- | :--- | :--- |
| **M1.0** | Windows toolchain (`MSVC 14.52`, Windows SDK `10.0.26100`, Rust `1.100.1`, Cargo `1.100.1`, WebView2), CPU-only Python `3.12.10` `.venv`, lockfile, React+TS+Vite Tauri v2 shell | [test_m1_0_scaffold.py](../../tests/test_m1_0_scaffold.py) |
| **M1.1** | Native Windows Security Bridge (`DPAPI`, `CredentialVault` `960B` ceiling, `UserConsentVerifier` + `CredUI`/`LogonUser` Owner-SID check, `RegisterHotKey` conflict probe), `arei-pipe-v1` Owner-SID DACL Named Pipe-to-ASGI transport | [m1_1-security-bridge.md](m1_1-security-bridge.md), [test_m1_1_windows_bridge.py](../../tests/test_m1_1_windows_bridge.py), [test_m1_1_named_pipe_asgi.py](../../tests/test_m1_1_named_pipe_asgi.py) |
| **M1.2** | Deterministic `R1–R4` classifier, Central PEP, signed single-use `ExecutionTicket`s, Core `SessionRegistry` & `ConfirmationManager`, `SecretRedactor`, Key Hierarchy (`MRK -> KEK_recovery -> ORK -> DEK_audit & K_audit_ckpt`), SQLCipher tamper-evident hash chain + external DPAPI tail checkpoint, Option A Offline Master Recovery Key ceremony | [m1_2-security-pep-audit.md](m1_2-security-pep-audit.md), [test_m1_2_security_pep_audit_recovery.py](../../tests/test_m1_2_security_pep_audit_recovery.py) |
| **M1.3** | Real-RSS `RamGovernor` (`7B` disabled by default; `3B = 5.28 GiB`, `1.5B = 3.64 GiB` provisional thresholds), `LlamaServerManager` (`127.0.0.1` loopback, `--no-webui`, `--api-key-file`), `GeminiAdapter` + `OpenAICompatibleAdapter` with transport-edge key injection, `LOCAL_ONLY` / `Incognito` hard-blocks (`0` outbound calls) | [m1_3-model-gateway-ram.md](m1_3-model-gateway-ram.md), [test_m1_3_model_gateway_ram.py](../../tests/test_m1_3_model_gateway_ram.py) |
| **M1.4** | `areid` Core daemon, typed `TaskOrchestrator` (`received -> ... -> completed`), `T=0ms` logical PEP gate freeze (`EMERGENCY_HALTED`), live Pipe session revocation hook, distinct `CANCELLATION_REQUESTED -> CONFIRMED_STOPPED` transitions, 4-bucket reconciliation, D-05 resume rules | [m1_4-daemon-orchestrator-estop.md](m1_4-daemon-orchestrator-estop.md), [test_m1_4_daemon_orchestrator_estop.py](../../tests/test_m1_4_daemon_orchestrator_estop.py) |
| **M1.5** | Tauri v2 + React + TS desktop UI, Rust `arei-pipe-v1` client (`CreateFileW` + `BCryptGenRandom` + `HMAC-SHA256`), `areid` launcher enforcing `--allowed-exe`, global hotkeys (`Ctrl+Alt+F12` / `F11`) + System Tray E-Stop, isolated approval modal, recovery key onboarding UI | [m1_5-desktop-app.md](m1_5-desktop-app.md), [test_m1_5_desktop_integration.py](../../tests/test_m1_5_desktop_integration.py) |
| **M1.6** | Compiled LTO release binary (`desktop.exe`), CPU-only & compressed vs installed footprint audit, security regressions, envelope/DPAPI recovery verification | [m1_6_footprint.json](m1_6_footprint.json), [test_m1_6_release_acceptance.py](../../tests/test_m1_6_release_acceptance.py) |

---

## 2. Measured Dependency & Storage Footprint (`m1_6_footprint.json`)

Measured via [build_and_measure_m1_6.py](../../packaging/build_and_measure_m1_6.py) after `tauri build --no-bundle`:

* **CPU-Only Python Dependency Gate:** `34` packages installed, `pip check` clean (`No broken requirements found`), **0** `nvidia`, `cuda`, `triton`, or `torch` wheels present.
* **Component Breakdown (Clean `install_root/` Excludes `node_modules`, `target/debug`, `target/release` Build Cache):**
  * Compiled LTO Tauri Release Binary (`desktop.exe`): **`4.68 MB`**
  * Built React + Vite Frontend (`dist/`): **`0.23 MB`**
  * Core Python 3.12 `.venv` (`34` pkgs): **`80.49 MB`**
  * Core `src/` + `pyproject.toml` + lockfile: **`0.51 MB`**
  * Embedded `llama.cpp` CPU runtime: **`69.20 MB`** *(Optional Vulkan runtime: `76.75 MB`)*
  * Baseline `Qwen2.5-3B-Instruct Q4_K_M`: **`2,007.42 MB`** *(Optional `1.5B`: `1,065.56 MB`)*
* **Compressed vs Installed Totals:**
  * Compressed runtime `.zip` (desktop + Core + venv + `llama-cpu`): **`50.54 MB`** (~**`2.01 GiB`** download including `3B Q4_K_M`).
  * **Mandatory Phase 1 Installed Footprint (`install_root/`):** **`2.112 GiB`** (`2,267,581,698` bytes).
  * **Installed + Full `5.50 GiB` Architecture Reserves** (`1.0 GiB` DB + `2.0 GiB` Cache/Logs + `2.5 GiB` Update Reserve): **`7.612 GiB`** against the **`20.0 GiB`** target ceiling (**PASS**, leaving `~11.4–12.4 GiB` headroom for Phases 3–4 speech/vision/Playwright).

---

## 3. Security Verification Summary

1. **Owner-SID Named Pipe & Production Allowlist:** Verified via Rust `cargo test` (`test_rust_pipe_client_interop_with_python_areid`) and Python subprocess tests pinning `--allowed-exe` to `desktop.exe` (unauthorized executables rejected at handshake via `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW`).
2. **PEP, Tickets & Downgrade Prevention:** Verified R1–R4 deterministic floor, simulated LLM downgrade (`R4 -> R1`) rejection + audit capture, L2 default isolation across actors/workspaces, single-use `ExecutionTicket` target binding & anti-replay, and forged ticket rejection.
3. **Audit Chain & Key Hierarchy:** Verified SQLCipher non-plaintext file header, zero raw recovery key persistence in DB/files/vault, recovery envelope tamper fail-closed behavior, full DPAPI-loss recovery unwrapping `ORK` + revoking active sessions + maintaining intact chain, and deterministic detection of field edits, mid-chain deletion, row reordering, tail truncation, DB wipe, and external checkpoint tampering.
4. **Cloud Privacy & Secret Isolation:** Verified `LOCAL_ONLY` and `Incognito` produce `0` outbound HTTP calls, transport-edge key injection, `SecretRedactor` scrubbing prior to LLM dispatch & audit logs, and zero `localStorage` / `sessionStorage` / secret strings in WebView source.

---

## 4. Known Limitations & Preserved Conditionals

1. **Host Free RAM During Automated CI Run:** During automated pytest runs with VS Code/Antigravity/Rust build caches active, host free RAM was below `3.64 GiB`, so the RAM Governor accurately skipped `test_real_llama_server_lifecycle_and_safe_unload` rather than overloading system memory (`37 passed, 1 skipped`). Real `llama-server` inference + E-Stop termination remain covered by Phase 0 (`V-01`) and deterministic lifecycle tests; full interactive desktop launch testing should be run manually with normal desktop RAM headroom (`>= 5.28 GiB` free for `3B`).
2. **Interactive Biometric & GUI Prompt:** `UserConsentVerifier` readiness is checked live against Windows (`Available`), while interactive biometric popup click-through and `CredUIPromptForCredentials` dialogs rely on OS modal interaction and remain manually verified at desktop session launch.
3. **Windows Account Compromise Boundary:** Hash-chained audit logs + external DPAPI tail checkpoints detect partial tampering, corruption, deletion, and truncation, but cannot protect against an attacker already executing interactively inside the active Windows Owner user session with full control over both SQLCipher and Windows Credential Manager.
4. **Phase 0 Conditionals Preserved:** `V-02` (local VLM deferred to Phase 3; `RapidOCR` dark-mode spacing open) and `V-04` (Playwright Chromium final disk audit deferred to Phase 4).

---

## 5. Installation & Launch Instructions (`install_root` / Developer Mode)

1. **Prerequisites (Installed on Host):** Python `3.12.10` (`core\.venv`), Rust/Cargo `1.100.1`, MSVC Build Tools + Windows SDK `10.0.26100.0`, WebView2 Runtime, and cached `.phase0-cache\llama\` models.
2. **Desktop Production Build:**
   ```powershell
   cd C:\Projects\A-Rei\apps\desktop
   npm run build
   npm run tauri build -- --no-bundle
   ```
   Produces `C:\Projects\A-Rei\apps\desktop\src-tauri\target\release\desktop.exe`.
3. **Launch Integrated A-Rei Desktop:**
   * Launch `desktop.exe` (or `npm run tauri dev` during development). The Rust host automatically provisions the per-launch CSPRNG Named Pipe bootstrap secret into child env, spawns `areid` (`python -m arei_core.runtime.daemon --allowed-exe <exe_path>`), connects over `\\.\pipe\arei-core-<sid>`, probes `Ctrl+Alt+F12` / `Ctrl+Alt+F11`, and guides the owner through the one-time Offline Master Recovery Key onboarding ceremony.
4. **Independent Test Verification:**
   ```powershell
   cd C:\Projects\A-Rei
   .\core\.venv\Scripts\python.exe -m pytest -v tests\
   .\core\.venv\Scripts\python.exe -m pip check
   cd C:\Projects\A-Rei\apps\desktop\src-tauri
   cargo test
   ```
