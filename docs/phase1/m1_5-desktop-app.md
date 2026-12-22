# A-Rei — Phase 1 Milestone M1.5: Tauri v2 + React Desktop Application

> **Status:** **M1.5 COMPLETE (PENDING FINAL BUILD & TEST VERIFICATION)**  
> **Date:** 22 December 2026  
> **Scope:** Strictly `M1.5` (`apps/desktop/`): Rust `arei-pipe-v1` Named Pipe client, `areid` launcher with `--allowed-exe` enforcement, global hotkey & System Tray E-Stop, React + TypeScript chat workspace, Tier 2/3 Confirmation modal, Offline Recovery Key onboarding UI, provider vault onboarding, and live RAM/model diagnostics.

---

## 1. Architecture & Zero-WebView-Secret Design

1. **Rust Host (`apps/desktop/src-tauri/src/`):**
   - `pipe_client.rs`: Native Windows `CreateFileW` + `BCryptGenRandom` + `HMAC-SHA256` `arei-pipe-v1` client verifying mutual `server_proof` and per-frame response MACs over `\\.\pipe\arei-core-<sid>`.
   - `core_host.rs`: Mints 32-byte `bootstrap_secret` strictly inside Rust RAM, passes `AREI_PIPE_BOOTSTRAP_HEX` only into the child `areid` process environment, and enforces `--allowed-exe <current_exe>` on `areid` so unauthorized local processes are blocked by `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW`.
   - `lib.rs`: Registers `CommandOrControl+Alt+F12` global shortcut with automatic fallback to `CommandOrControl+Alt+F11` and startup conflict banner telemetry, configures the Windows System Tray (`EMERGENCY STOP`, `Show A-Rei`, `Quit A-Rei`), and exposes typed Tauri commands without returning raw credentials to WebView2.

2. **WebView2 Frontend (`apps/desktop/src/`):**
   - Strict CSP (`default-src 'self'`), zero `localStorage` / `sessionStorage` secret storage.
   - Implements first-run Offline Master Recovery Key onboarding ceremony, Chat & Model Gateway privacy/route selector (`LOCAL_ONLY` default + `Incognito`), live RAM Governor & worker RSS telemetry, isolated Owner Confirmation Modal (`TIER_2` / `TIER_3`), Emergency Stop overlay (`CANCELLATION_REQUESTED` -> `CONFIRMED_STOPPED` + 4-bucket reconciliation + D-05 resume gating), Provider Vault onboarding, Audit Chain verifier, and Recovery executor.
