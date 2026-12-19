# A-Rei — Threat Model & Platform Security Integration Strategy

> **Document Status:** Living Architecture Blueprint (Planning Phase — No Implementation)  
> **Last Updated:** 18 December 2026  
> **Covers:** Security Assumptions, Threat Model & Mitigations, Windows 11 & Android Security Integration Strategy

---

## 1. Security Assumptions & Trust Boundaries

A-Rei's security guarantees rest on the following explicit assumptions:

1. **OS & Hardware Integrity:** Windows 11 and Android OS kernels, TPM 2.0 / Android Keystore hardware, and vendor security patches are intact and uncompromised (not rooted/jailbroken or running owner-installed malware outside A-Rei).
2. **Physical & OS Lock Discipline:** The owner locks Windows/Android when unattended and protects the **Offline Master Recovery Key** offline.
3. **Cloud Provider Boundaries:** When the owner explicitly enables cloud AI providers, prompts/attachments sent to those providers leave the device under that provider's API terms; A-Rei strips credentials before dispatch and minimizes unnecessary data transmission.
4. **Antigravity Independence:** Development environment tools (Google Antigravity) are out of the runtime trust boundary once A-Rei runs.

### Primary Trust Boundaries
* **TB-1:** Untrusted external data (web, email, docs, camera OCR, community plugins) ↔ **A-Rei Core**.
* **TB-2:** A-Rei Core (privileged PEP & vault access) ↔ **UI / Local IPC clients**.
* **TB-3:** A-Rei Core ↔ **Isolated Plugin / Computer-Control / Self-Dev Worker Processes**.
* **TB-4:** Windows 11 Core ↔ **Android Companion** (across untrusted Wi-Fi / internet networks).
* **TB-5:** A-Rei Core ↔ **External Cloud AI APIs**.

---

## 2. Threat Model & Mitigations

| ID | Threat Scenario | Attack Vector | Impact | Architectural Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | **Indirect Prompt Injection → Unauthorized Action** | Malicious instructions hidden in a webpage, PDF, email, or repo trick the LLM into calling file-delete, shell, or messaging tools. | Data loss, secret theft, external impersonation | Central PEP enforces R1–R4 outside LLM; `tainted_external` tag forces **Tier 2/3 UI Confirmation**; UI shows exact command/target outside chat stream. |
| **T2** | **Malicious or Compromised Plugin** | Community plugin or compromised update attempts to read `~/.ssh`, Windows credentials, or exfiltrate memory. | Credential/data breach | Per-version manifest & permission-diff review; separate process/AppContainer isolation; narrow RPC API; zero direct vault access; instant revocation. |
| **T3** | **Local IPC / UI Spoofing** | Rogue local script on Windows connects to `areid` IPC port or overlays a fake approval dialog. | Unauthorized R3/R4 execution | Named Pipe with strict Owner-SID ACL + per-launch mutual auth token; Tier 3 operations invoke **OS-native Windows Hello / CredUI** (cannot be faked by app dialogs). |
| **T4** | **Voice Spoofing / Background Audio** | Video playback or bystander speaks "A-Rei, approve deletion" or "send money." | Unauthorized execution | **Voice is strictly Tier 1 input.** Voice cannot approve Tier 2 or Tier 3 actions; high-risk actions require physical UI interaction + biometrics/PIN. |
| **T5** | **Secret Leakage into Prompts or Logs** | API keys, OAuth tokens, or Recovery Key accidentally included in debug logs, LLM context, or long-term memory. | Account takeover / API billing abuse | Secrets reside only in OS vaults; Model Gateway injects headers only at transport edge; deterministic Redaction Filter scans logs, memory, and outbound prompts. |
| **T6** | **Cross-Device Sync Interception / Rogue Pairing** | Attacker on shared Wi-Fi spoofs Android companion or intercepts memory sync. | Private memory exposure / remote control | Mutual Ed25519/X25519 device keys + E2EE channel; new pairing requires QR/SAS + **Tier 3 approval** on an existing trusted device. |
| **T7** | **Self-Development Escape** | Experimental capability generated in Phase 6 modifies Core policy or installs itself silently. | Loss of owner control | Self-dev runs in isolated worktree/sandbox without production secrets; static security + test gates; **Tier 3 Owner Approval** required before Core registration. |
| **T8** | **Runaway Agent / 16 GB RAM Exhaustion** | Recursive agent loop or parallel model loads exhaust 16 GB RAM, freezing Windows 11. | Denial of service / OS instability | RAM Governor enforces model concurrency caps; Windows Job Objects cap worker memory/CPU; E-Stop kills loops immediately. |

---

## 3. Windows 11 & Android Security Integration Strategy

### 3.1 Windows 11 Security Architecture

| Capability | Native Windows Mechanism | Design Choice |
| :--- | :--- | :--- |
| **Credential & API Key Storage** | **Windows Credential Manager + DPAPI** (`CryptProtectData` scoped to current Windows user) + CNG/TPM-backed key wrapping | Secrets are encrypted at rest by the OS user key; never stored in plaintext config files. |
| **Tier 3 Step-Up Authentication** | **`Windows.Security.Credentials.UI.UserConsentVerifier`** (Hello Face/Fingerprint/PIN) with **`CredUIPromptForWindowsCredentials`** fallback | Native OS-rendered prompt resistant to UI spoofing; gracefully handles laptops without biometric hardware via TPM PIN/password. |
| **Core ↔ UI IPC Security** | **Windows Named Pipes** (`\\.\pipe\arei-core-<sid>`) with explicit **DACL** allowing only the Owner SID + per-session HMAC token | Eliminates unauthenticated `localhost` TCP port exposure to other local processes or browser tabs. |
| **Process & Plugin Isolation** | **Windows Job Objects** (RAM/CPU caps, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, UI limits) + **AppContainer / Low-Integrity tokens** for high-risk plugins | Prevents runaway memory use on 16 GB RAM and blocks unauthorized filesystem/registry access by unverified plugins. |
| **Database Encryption** | **SQLCipher** (AES-256) with database key wrapped via DPAPI/Owner Key | Protects long-term memory, task history, and audit metadata at rest. |

### 3.2 Android Companion Security Architecture

| Capability | Native Android Mechanism | Design Choice |
| :--- | :--- | :--- |
| **Device Identity & Key Storage** | **Android Keystore** (TEE / StrongBox hardware-backed EC/Ed25519 keys; `setUserAuthenticationRequired(true)` for Tier 3 signing) | Private device keys cannot be extracted even if app storage is inspected. |
| **Local Secret Storage** | **EncryptedSharedPreferences / SQLCipher** keyed via Android Keystore | Protects cached sync metadata and session state at rest. |
| **Tier 3 Step-Up Authentication** | **`androidx.biometric.BiometricPrompt`** (`BIOMETRIC_STRONG` with `DEVICE_CREDENTIAL` fallback) | Verifies owner identity natively before approving remote R3/R4 actions or pairing. |
| **UI & Sensor Privacy** | **`WindowManager.LayoutParams.FLAG_SECURE`** on approval/recovery screens; Foreground Service + persistent OS indicator for mic/camera | Blocks screenshots/recents thumbnails of sensitive approvals; guarantees transparent mic/camera usage. |
| **Windows ↔ Android Channel** | Mutual-authenticated E2EE transport (TLS 1.3 with pinned device certs or Noise IK/XX over Tailscale/WireGuard/LAN) | Zero reliance on unencrypted LAN traffic or unauthenticated cloud relays. |
