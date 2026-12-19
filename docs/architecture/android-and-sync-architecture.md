# A-Rei — Android Companion & Cross-Device Sync Architecture

> **Document Status:** **CONFIRMED BY OWNER (18 December 2026)** — Covers Decisions **D-09A through D-09E**  
> **Last Updated:** 18 December 2026  
> **Preserved Invariants:** Owner-First Authority (D-01), Tiered Auth & Offline Recovery (D-02), Risk/Autonomy/E-Stop (D-03–D-05), Memory Privacy & Deletion Tombstones (D-06), Core/Gateway Isolation (D-07–D-08).

---

## 1. D-09A — Android Client Stack (**CONFIRMED**)

* **Technology:** **Native Kotlin + Jetpack Compose**.
* **Mandatory Security Requirements:**
  1. Use **Android Keystore** with hardware-backed protection (TEE / StrongBox) wherever available on the device.
  2. Use **`BiometricPrompt`** (with OS-protected device credential fallback) for Tier 3 fresh authentication.
  3. Encrypt all locally cached data at rest (`SQLCipher` / EncryptedSharedPreferences keyed via Android Keystore) so cached information cannot be casually accessed if the device is lost.
  4. Keep Android security, authentication, and `FLAG_SECURE` approval UI strictly independent of the Windows desktop UI.

---

## 2. D-09B — Transport, Cryptography & NAT Traversal (**CONFIRMED**)

* **Transport Strategy:** **Hybrid Direct LAN + Private Mesh VPN (Tailscale / WireGuard)** with **mandatory application-layer end-to-end encryption (E2EE)** and **zero public router ports** exposed on Windows.
* **Mandatory Security & Engineering Requirements:**
  1. **Established Cryptography Only:** Use established, independently reviewed cryptographic protocols and libraries (e.g., TLS 1.3 with pinned mutual Ed25519/X25519 device identities or audited Noise/libsodium primitives). **Never invent custom cryptographic algorithms.**
  2. **Independent Mutual Auth:** Authenticate and authorize both devices independently at the application layer. **VPN/LAN connectivity never replaces application-layer authentication.**
  3. **Resilient Network Transitions:** Handle Wi-Fi ↔ cellular switching, sleep/disconnection, and reconnection cleanly without dropping security invariants or duplicating actions.
  4. **Dependency Verification:** Verify current Tailscale free-tier terms and limitations before locking Tailscale as a dependency (keeping pure WireGuard/LAN viable).
  5. **Honest Remote Execution Reporting:** Remote actions triggered from Android must **never** be reported as successful until Windows Core explicitly confirms execution.

---

## 3. D-09C — Authoritative Hub & Selective Sync Scope (**CONFIRMED**)

**Windows 11 is the Primary Authoritative Hub.** Android acts as an authenticated, selective edge companion.

| Sync Category | Policy | Controls |
| :--- | :---: | :--- |
| **Approved M3 summaries & preferences** | **Sync (E2EE)** | Owner-controlled sync settings; selective scope. |
| **Active tasks & reminders** | **Sync (E2EE)** | Bi-directional HLC-ordered updates. |
| **Bounded recent conversation continuity** | **Sync (E2EE)** | Bounded rolling window only (not full archive). |
| **Pending Tier 2/3 approvals** | **Sync (E2EE)** | Verified action summaries + consequences rendered on Android. |
| **Deletion tombstones (D-06)** | **Sync (E2EE, Mandatory)** | Prevents stale offline devices from resurrecting deleted memories/tasks. |
| **Incognito sessions** | **NEVER Sync** | Strictly confined to the single initiating device. |
| **API keys & provider tokens** | **NEVER Sync** | Isolated strictly in Windows Credential Manager/DPAPI. |
| **Offline Master Recovery Key** | **NEVER Sync** | Strictly offline per D-02. |
| **Full M2 raw history & M4 workspace indexes** | **NEVER Sync** | Queried on-demand over E2EE when needed; keeps phone storage/exposure minimal. |
| **Local AI / Speech / Vision models** | **NEVER Sync** | Inference runs on Windows Core or authorized cloud via Model Gateway. |

* **Owner Sync Controls & Cache Revocation:** Provide granular owner-controlled sync toggles, secure local cache wiping on Android, and device-specific data revocation at the Windows hub.

---

## 4. D-09D — Offline Conflict Resolution & Device Revocation (**CONFIRMED**)

1. **Tombstone-Wins Invariant:** Deletion tombstones always override older offline edits or creations on any reconnecting device.
2. **Deterministic Merging:** Chat turns and task updates merge via **Hybrid Logical Clocks (HLC)** and per-device monotonic sequence IDs.
3. **Owner-Mediated M3 Conflicts:** Concurrent offline edits to the same M3 fact preserve both versions and present a clear resolution choice to the owner.
4. **Immutable Policy Protection:** Security policies, risk floors, and autonomy limits can **never** be relaxed through offline edits.
5. **Per-Device Revocation:**
   * Revoking a device from Windows immediately invalidates its authorization, device public key, and session tokens at the Windows hub.
   * Reconnection attempts from revoked device keys/credentials are unconditionally rejected.
   * **Honest Remote Wipe Limitation:** Remote cache wiping of a lost/offline Android device is treated as **best-effort** upon next reachability—never assumed guaranteed while offline (which is why on-device encryption at rest under D-09A is mandatory).
6. **Auditable Lifecycle Events:** Maintain minimal, privacy-safe audit logs for all device pairing, revocation, and synchronization events.

---

## 5. D-09E — Android Companion Capabilities & Unreachable E-Stop Behavior (**CONFIRMED**)

* **Initial Explicit-Trigger Scope:**
  * Encrypted text & explicit voice-to-Core interaction.
  * User-triggered Camera input and Share-to-A-Rei (zero silent background camera/mic capture).
  * Reminders and briefings.
  * Remote Tier 2 UI confirmations and Tier 3 `BiometricPrompt` approvals (`FLAG_SECURE` screens).
  * **Android Emergency Stop** control.
* **Disabled by Default:** Automatic Android notification reading, SMS/call-log access, and Android Accessibility automation remain **disabled by default** and require separate future security review and explicit owner authorization.
* **Unreachable Windows Emergency Stop Rule:**
  * If the Windows PC is offline, asleep, or unreachable when Android Emergency Stop is triggered, Android must **clearly report that remote Emergency Stop has NOT yet been confirmed**, halt any local Android activity immediately, and **queue the high-priority halt request** for safe delivery as soon as connectivity returns—**never** falsely claiming Windows Core has stopped.
