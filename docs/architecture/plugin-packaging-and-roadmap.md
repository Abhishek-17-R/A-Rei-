# A-Rei — Plugin Lifecycle, Packaging & Development Roadmap

> **Document Status:** **CONFIRMED BY OWNER (18 December 2026)** — Covers Decisions **D-10A through D-10E**  
> **Last Updated:** 18 December 2026  
> **Preserved Decisions:** D-01 through D-09

---

## 1. D-10A — Canonical Plugin Contract, Skills & Optional MCP (**CONFIRMED**)

1. **Canonical Plugin Manifest (`arei-plugin.json` / `.toml`):** Declares `plugin_id`, semantic `version`, verified `publisher`, `execution_profile`, exact `declared_capabilities` (paths, network domains, tools, UI hooks), `max_risk_ceiling`, package SHA-256 digest, and cryptographic signature.
2. **Signature ≠ Safety:** A-Rei verifies publisher identity, package signature, digest, and dependency integrity—**however, a valid signature alone never marks a plugin safe or skips permission/sandbox checks.**
3. **Versioned Plugin SDK:** Maintain a versioned, documented canonical Plugin SDK compatibility contract.
4. **Declarative Skills / Workflows Layer:** Skills are non-executable workflow definitions composing *already authorized* tools. **Skills must never introduce new permissions or execute arbitrary code.**
5. **Optional PEP-Mediated MCP Adapter:** MCP is an optional integration adapter, never a mandatory dependency. All MCP tools pass through the **exact same PEP, R1–R4 risk classifier, taint tracker, Tier 1–3 auth gate, and audit pipeline** as native plugins.

---

## 2. D-10B — Plugin Trust States, Per-Version Review & Sandboxing (**CONFIRMED**)

### Trust States & Version Rules
* **Four Trust States:** `official` · `community_reviewed` · `unverified` · `revoked`.
* **No Cross-Version Permission Inheritance:** Upgrading `v1.0.0 → v1.1.0` never inherits prior authorization. Every update undergoes **fresh signature, dependency, vulnerability, and permission-diff checks** and requires fresh owner approval.
* **Immediate Revocation:** Revoking a plugin blocks it immediately—terminating active plugin workers and cancelling/blocking future scheduled tasks.

### Dual Isolation Profiles (Windows 11)
* **Critical Distinction:** A **Windows Job Object** is a resource and process-management boundary (RAM/CPU caps, kill-on-close, process tree termination), **not a complete security sandbox**. **AppContainer** and **Low-Integrity** are distinct Windows security mechanisms; A-Rei must select and test the appropriate mechanism per plugin category:
  * **Profile A — Restricted Subprocess + Job Object:** Reviewed low/moderate-risk connectors using least-privilege filesystem/network/process scopes and scrubbed environment variables.
  * **Profile B — Hardened Sandbox (AppContainer or tested Low-Integrity + Job Object):** Mandatory for `unverified` community plugins, untrusted parsers, and high-risk third-party execution, with strict filesystem, network allowlist, and process restrictions.
* **Zero Vault/Policy Access:** No plugin ever receives direct access to API keys, credential vaults (`DPAPI`/`CredMan`), core security policies, or the PEP.

---

## 3. D-10C — Update Manager & Phase 6 Self-Development (**CONFIRMED**)

### Update Manager
1. Verify cryptographic signatures and SHA-256 hashes before any Core, model, or plugin installation.
2. Require explicit owner approval with clear changelogs and permission diffs (**Tier 2** for routine verified updates; **Tier 3** for security/Core updates).
3. Capture encrypted pre-update snapshots and backups protected under the **D-06B encryption & key hierarchy**.
4. Explicitly **test database migration rollback and recovery** prior to release.
5. **External Side-Effect Limitation:** Documentation and UI must honestly note that local rollback restores local state/databases/files—**it cannot automatically undo external side effects** (sent emails, external API mutations, published actions).

### Controlled Self-Development (Strictly Deferred to Phase 6)
* Deferred until Phase 0–5 security prerequisites are proven and validated.
* Runs inside an isolated sandbox/worktree with **zero access to production credentials** and **no ability to bypass the PEP**.
* Generated capabilities must pass automated tests, static security review, permission-diff inspection, and **Tier 3 Fresh Step-Up Owner Approval** before registration or activation.

---

## 4. D-10D — Packaging Boundary & 19–20 GB Validation Controls (**CONFIRMED**)

* **Boundary Split:**
  * `install_root/` *(Measured against the 19–20 GB engineering constraint)*: Core (`areid`), Tauri UI, shared CPU-only Python 3.12+ runtime, `llama-server`, baseline `3B–4B Q4_K_M` model, baseline Speech + OCR assets, Core plugins + Playwright browser binary, bounded cache/log limits (~2 GB), and Update/Staging reserve (~2.5 GB).
  * `user_data/` *(Accounted separately)*: User workspaces, optional extra models/voices, user backups, Android APK/mobile storage.
* **Mandatory Measurement & Honesty Rules:**
  * Measure **all** mandatory installed components together.
  * Report **compressed download size** and **actual installed disk footprint** separately.
  * Verify **CPU-only dependencies** (zero CUDA wheels) via lockfile inspection and clean-install CI tests.
  * Treat **19–20 GB as an engineering constraint, not a guaranteed figure**—if real measurement exceeds the target, **report it honestly and propose concrete trade-off alternatives** rather than hiding required components.

---

## 5. D-10E — Phase 0–6 Development Roadmap & Mandatory Acceptance Gates (**CONFIRMED**)

**Gating Invariant:** Every phase has documented acceptance criteria and test evidence. **Failed acceptance gates halt progression until issues are resolved and retested.** **Phase 0 is strictly mandatory**—no Phase 1 application coding begins until hardware benchmarks, dependency validation, packaging feasibility, and baseline security prerequisites pass.

| Phase | Objective | Mandatory Exit Acceptance Criteria & Test Evidence |
| :--- | :--- | :--- |
| **Phase 0: Baseline & Hardware Benchmarks** *(Mandatory Gate)* | Validate hardware, dependencies, packaging feasibility, and security baseline before app implementation | Real-hardware benchmark report on target 16 GB laptop (TTFT, tok/s, real RSS, thermals, concurrent load, `faster-whisper`, `Piper`, OCR); CPU-only `uv` lockfile + `SQLCipher`/`sqlite-vec` Windows ABI verification; `Ctrl+Alt+F12` Intel iGPU hotkey conflict check; clean dependency footprint measurement vs 19–20 GB constraint; Tailscale free-tier verification. |
| **Phase 1: Core Spine & Desktop Chat** | Establish secure local Core, Model Gateway, and Tauri desktop chat | `areid` + Tauri Named Pipe Owner-SID DACL verified; DPAPI + Windows Hello (`UserConsentVerifier`) Tier 1–3 tests passing; zero-secret-leak tests across logs/prompts; hash-chained audit log integrity verified; `llama.cpp` + Gemini + OpenAI-compat routing tested; E-Stop hotkey (`Ctrl+Alt+F12`/`F11`) + tray halt latency verified. |
| **Phase 2: Memory & Safe Local Tools** | Deliver D-06 privacy-first memory & D-03/D-04 bounded tools | `SQLCipher` + `FTS5` key hierarchy + rotation + encrypted backup/restore verified; tombstone anti-resurrection tests passing; Incognito background-task cancellation/isolation tests passing; 30-day candidate expiry sweep verified; Level 2 defaults & non-transferable workspace isolation tests passing. |
| **Phase 3: Voice, Vision & RAM Governor** | Add multimodal I/O within 16 GB RAM limits | Local `openWakeWord`, `faster-whisper`, `Piper` + explicit mic permission/indicator/mute verified; OCR-first + on-demand/cloud vision obeying D-06 privacy verified; independent worker lifecycle tests; real-RSS RAM Governor + safe-cancellation stress tests passing without OS swap lockup. |
| **Phase 4: Computer Control, Agents & Skills** | Deliver verified multi-step automation & declarative Skills | Scoped Playwright & verified Windows UI automation tests; specialist agent role isolation verified; declarative Skills blocked from adding permissions/arbitrary code; indirect prompt-injection taint-escalation tests passing; full 6-stage E-Stop + 4-bucket reconciliation verified mid-task. |
| **Phase 5: Android Companion & E2EE Sync** | Deliver Kotlin companion & Windows-authoritative E2EE sync | Native Kotlin + Keystore + `BiometricPrompt` + `FLAG_SECURE` verified; QR/SAS + Tier 3 pairing verified; Direct LAN + Tailscale/WireGuard + established app-layer E2EE mutual-auth tests; Tombstone-Wins & HLC merge tests; instant hub revocation tests; unreachable-Windows E-Stop honesty & queue-delivery verified. |
| **Phase 6: Plugins, Updates & Self-Dev** *(Deferred Until Security Prerequisites Validated)* | Deliver extensible ecosystem, updates & isolated self-dev | Canonical Plugin SDK + Job Object + tested AppContainer/Low-Integrity isolation tests; per-version signature/vuln/permission-diff tests; optional MCP-through-PEP tests; signed Update Manager + DB migration rollback tests; isolated Self-Dev security/test/Tier 3 gate tests; clean **19–20 GB** packaging audit. |
