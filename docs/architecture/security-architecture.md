# A-Rei — Security Architecture Document

> **Document Status:** Living Architecture Blueprint (Planning Phase — No Implementation)  
> **Last Updated:** 18 December 2026  
> **Covers:** Security Architecture Overview, Owner-First Authority Model (Confirmed), Permission & Authorization Model, Tiered Authentication & Recovery (Confirmed), Audit Logging & State Recovery Design

---

## 1. Security Architecture Principles

Security in A-Rei is a **structural foundation**, not an application layer added after automation works.

1. **Deterministic Enforcement Outside AI Context:** No LLM, prompt, or model output is ever trusted to enforce policy. Authorization lives strictly in deterministic code inside **A-Rei Core**.
2. **Default-Deny Capability Model:** Actors (Agents, Plugins, Connected Devices) begin with zero ambient authority and receive only explicit, scoped, revocable grants.
3. **Impact- and Context-Based Risk:** Permissions are evaluated on *what an action actually affects* in its current context—not merely which tool or app name is invoked.
4. **Separation of Data and Control Planes:** Untrusted content (web pages, emails, documents, unverified plugin responses) cannot directly trigger privileged actions or spoof approval interfaces.

---

## 2. Decision 1 — Owner-First Authority Model (**CONFIRMED**)

The **Owner (Abhishek)** holds ultimate, non-delegable authority over A-Rei.

### Authority Hierarchy

```text
┌───────────────────────────────────────────────────────────┐
│  1. OWNER — ABHISHEK                                      │
│     Ultimate authority · Security policy control · Halt   │
└─────────────────────────────┬─────────────────────────────┘
                              ▼
┌───────────────────────────────────────────────────────────┐
│  2. A-REI CORE (Policy Enforcement Point)                 │
│     Enforces owner policies · Mediates every action       │
└──────────┬──────────────────┬──────────────────┬──────────┘
           ▼                  ▼                  ▼
┌────────────────┐  ┌──────────────────┐  ┌────────────────┐
│ 3. AGENTS      │  │ 4. PLUGINS       │  │ 5. DEVICES     │
│ Limited, role- │  │ Granted, manifest│  │ Authenticated  │
│ scoped tokens  │  │ -scoped access   │  │ paired clients │
└────────────────┘  └──────────────────┘  └────────────────┘
```

### Non-Negotiable Architectural Invariants

1. **No Self-Escalation by Core:** A-Rei cannot modify owner security policies, raise its own autonomy ceiling, or expand its own permissions.
2. **No Agent/Plugin Policy Mutation:** Agents and plugins cannot modify core security policies, trust labels, or capability grants.
3. **Prompt Immunity:** AI models (local or cloud) cannot override authorization rules through system prompts, user-like injected text, or tool outputs.
4. **Mandatory Central Mediation:** 100% of tool calls, file mutations, network actions, computer-control steps, and memory writes pass through A-Rei Core's central **Policy Enforcement Point (PEP)**.
5. **Bounded, Traceable, Revocable Delegation:** Every delegated permission carries an explicit scope (targets, operations, expiry/quota), links to an `actor_id` and `audit_id`, and can be revoked immediately.
6. **Unconditional Owner Override:** The owner can inspect, revoke any grant, unpair any device, and halt execution at any time.

---

## 3. Permission & Authorization Model

### 3.1 Central Policy Enforcement Point (PEP)

Every execution path follows a single mandatory pipeline:

`Intent / Plan Step` → `Context & Risk Classifier` → `Central PEP (Policy Check)` → `Auth Gate (Tier 1 / 2 / 3)` → `Execution Ticket` → `Isolated Runner` → `Verification & Audit`

* **Execution Tickets:** Action runners (filesystem, shell, Playwright, UI automation, plugins) only accept short-lived, single-action or tightly scoped **Execution Tickets** minted by the PEP after policy and auth checks pass. Runners do not accept raw requests from Agents or LLMs.
* **No Shared "God" Identity:** Each specialist agent (Research, Coding, Computer Use, Memory, etc.) runs under its own capability profile. For example, a Research Agent cannot invoke Computer Use tools directly—it must hand a plan step back to the Task Orchestrator, which re-evaluates policy for the target capability.

### 3.2 Policy Evaluation Tuple

For every proposed action, the PEP evaluates:

$$\text{Decision} = \text{Evaluate}(\text{Actor}, \text{TrustState}, \text{AutonomyLevel}, \text{RiskTier}, \text{ResourceScope}, \text{TaintState}, \text{SessionAuth})$$

* **Taint Tracking for Untrusted Inputs:** When an active plan ingests external untrusted data (web pages, emails, PDFs, third-party messages, unverified plugin output), the workflow state is marked `tainted_external`. While tainted, actions that would normally qualify for bounded routine execution (R2) or external communication are escalated to require explicit **Tier 2 UI Confirmation** to defeat indirect prompt injection.

### 3.3 Capability Registry Separation

* **Plugin Store / Installer:** Distributes packages (does not grant runtime authority).
* **Capability Registry:** Records installed components, version hashes, trust labels (`official`, `community-reviewed`, `unverified`, `revoked`), and owner-approved permission manifests.
* **Permission Engine (PEP):** Authorizes individual runtime requests against Registry grants + current context.

---

## 4. Decision 2 — Tiered Authentication & Recovery (**OFFICIALLY CONFIRMED**)

*Confirmed by Owner (Abhishek) on 18 December 2026.*

### 4.1 Three-Tier Authentication Model

| Tier | Name | Mechanism | Applicable Scope | Session & Caching Rules |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | **Trusted Session** | Unlocked OS session + bound local A-Rei session token | Normal conversation, R1 actions, and pre-approved Level 4 R2 routines | Configurable session expiry and inactivity timeout; auto-locks on OS screen lock. **Voice alone cannot elevate beyond Tier 1.** |
| **Tier 2** | **Trusted UI Confirmation** | Native A-Rei confirmation modal (isolated from chat UI) | Actions requiring explicit approval (R3 default; escalated R2) | Must clearly identify: **actor, exact action, target path/recipient, risk tier, and consequences/reversibility**. Cannot be approved via LLM chat text or voice. |
| **Tier 3** | **Fresh Step-Up Authentication** | **Windows Hello** (biometric/TPM PIN, OS credential fallback) · **Android BiometricPrompt** (device PIN/pattern fallback) | R4 Critical actions; R3 actions touching security, identity, or credentials; policy edits; plugin trust; self-dev activation; device pairing | **Zero caching.** Must be freshly verified for each critical operation. |

### 4.2 Recovery Design — Option A: Offline Master Recovery Key (**CONFIRMED**)

Because A-Rei runs independently without a mandatory paid cloud identity server, root recovery uses a cryptographic **Offline Master Recovery Key**:

1. **Generation:** Created once during initial owner setup via OS CSPRNG (256-bit key, displayed as a checksummed 24-word mnemonic or formatted key).
2. **Strict Storage Prohibition:**
   * Shown once to the owner for offline physical/personal-vault storage.
   * **Never** automatically uploaded to cloud storage.
   * **Never** stored in SQLite, JSON configs, environment variables, application directories, logs, or AI context.
3. **Cryptographic Role:** Wraps the Owner Root Key used to unlock encrypted state backups and re-assert root ownership after OS reinstall, TPM reset, or total device loss.
4. **Recovery Execution Protocol:**
   * Verify the Offline Master Recovery Key (Tier 3 local verification + key derivation check).
   * **Immediately revoke all existing sessions** and invalidate previously issued device/sync tokens.
   * Rotate root/sync encryption keys and allow fresh credential/device enrollment.
   * Write an immutable `OWNER_RECOVERY_EXECUTED` record to the audit log and trigger prominent notifications on all active/subsequent sessions.
5. **New Device Pairing:**
   * Requires **explicit approval (Tier 3 Step-Up)** from an already-trusted device via mutual public-key fingerprint / QR verification—or completion of the formal Recovery Procedure if no trusted device remains.

---

## 5. Audit Logging & State Recovery Design

### 5.1 Tamper-Evident Audit Log

* **Storage:** Dedicated append-only table in SQLite (with WAL mode and strict file permissions), rotated/archived within bounded disk limits without silently purging security-critical audit history.
* **Hash Chaining:** Each audit entry stores `SHA-256(prev_entry_hash || canonical_payload)` so unauthorized manual tampering or truncation is detectable on startup verification.
* **Recorded Fields:** `event_id`, `timestamp_utc`, `actor_type`, `actor_id`, `plan_id`, `action_type`, `target_summary`, `risk_tier`, `autonomy_level`, `auth_tier_used`, `policy_decision`, `outcome_status`, `snapshot_ref`.

### 5.2 Secret Scrubbing Pipeline

Before any telemetry, runtime log, audit record, or memory entry is persisted—or before any context is sent to a local/cloud LLM—a deterministic **Secret Redaction Filter** strips API-key formats, Bearer/OAuth tokens, credential environment values, and DPAPI/Keystore handles.

### 5.3 Pre-Action Snapshots & Rollback

* **Bounded Working Reserve:** Uses the allocated **2.5 GB Update/Working Reserve** (within the 19–20 GB Windows install target) for staging atomic updates and pre-action snapshots.
* **File/Project Rollback:** Before R2/R3 bulk edits, migrations, or core/plugin updates, A-Rei records a lightweight file snapshot or Git checkpoint reference so the owner can roll back cleanly if an action fails or is halted.
