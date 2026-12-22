# A-Rei — Phase 1 Milestone M1.2: Central PEP, Audit Integrity, Key Hierarchy & Recovery

> **Status:** **M1.2 COMPLETE (PENDING FINAL VERIFICATION RUN)**  
> **Date:** 22 December 2026  
> **Scope:** Strictly `M1.2` (`core/src/arei_core/security/`): deterministic R1–R4 classifier, Central PEP, signed single-use `ExecutionTicket`s, `SessionRegistry`, `ConfirmationManager`, `SecretRedactor`, Key Hierarchy (`MRK -> KEK_recovery -> ORK -> DEK_audit & K_audit_ckpt`), SQLCipher tamper-evident hash chain with external DPAPI tail checkpoint, and Option A Offline Recovery ceremony.

---

## 1. Key Security Invariants Implemented

1. **Deterministic Risk & Zero LLM Override (`risk.py`, `pep.py`):**
   - `classify_action_risk()` classifies `R1`–`R4` deterministically from action semantics, target sensitivity (`.env`, `.ssh`, `C:\Windows`, credential stores, audit/recovery artifacts), reversibility, external network egress, bulk count, `tainted_external`, and `uncertainty`.
   - Any LLM/agent `proposed_risk` below the deterministic floor fails closed with `downgrade_attempted=True`, logs `security.downgrade_attempt`, and enforces the higher risk tier.
   - New actors and workspaces default strictly to `L2 (Prepare)`; promotions require `owner_authorized=True`; `L4RoutineGrant` is bounded, non-tainted, target/action scoped, quota-limited, and never bypasses `R3`/`R4`.

2. **Single-Use Execution Tickets & Tiered Auth (`tickets.py`, `auth.py`):**
   - Execution runners only accept short-lived `HMAC-SHA256` `ExecutionTicket`s minted by the PEP and consumed once (anti-replay nonce store, target digest, actor/workspace match, and live E-Stop freeze checks).
   - `SessionRegistry` provides Core-wide Tier 1 session tracking and immediate revocation for E-Stop and Recovery.
   - `ConfirmationManager` rejects approvals lacking `from_trusted_ui=True` (blocking chat/LLM confirmation spoofing) and binds approvals to the exact `(actor_id, action_type, target, risk_tier)` digest.
   - `StepUpAuthenticator` wraps M1.1's uncached Windows Hello / `CredUI` verification.

3. **Key Hierarchy & Offline Master Recovery Key Ceremony (`keys.py`, `recovery.py`):**
   - Generates a 256-bit CSPRNG Offline Master Recovery Key formatted with a 24-bit SHA-256 checksum (`AREI-MRK1-...`) for one-time display only—never stored in SQLite, configs, logs, or DPAPI.
   - `ORK` (Owner Root Key) is encrypted twice: via OS DPAPI (`A-Rei:ork-dpapi` in Credential Manager for daily unlock) and via `AES-256-GCM` under `HKDF-SHA256(MRK)` (`recovery_wrapped_ork.json`). `MRK` is never used directly as a database key.
   - `complete_onboarding()` requires explicit offline acknowledgment and passes a live `KEK_recovery -> ORK` dry-run unwrap check before marking onboarding complete.
   - `execute_recovery()` verifies Tier 3 step-up + checksum + `ORK` unwrap, re-wraps `ORK` under fresh DPAPI, revokes all active Tier 1 sessions, and writes `OWNER_RECOVERY_EXECUTED` to the audit trail.

4. **SQLCipher Audit Hash Chain & Threat Boundary (`audit.py`, `redaction.py`):**
   - Scrubs all targets and metadata through `SecretRedactor` (API keys, Bearer/JWTs, embedded URL credentials, registered secrets) prior to persistence.
   - Encrypts `audit.db` with `sqlcipher3` (`DEK_audit`), `PRAGMA secure_delete = ON`, and `PRAGMA journal_mode = WAL`. Note: `PRAGMA cipher_memory_security = ON` was omitted after triggering a reproducible Windows stack overflow inside `sqlcipher3-wheels 0.5.7`.
   - Stores contiguous `seq` (`0..N`) + `SHA-256(prev_hash || canonical_payload)` inside SQLCipher paired with an HMAC-signed external tail checkpoint in DPAPI-protected Credential Manager (`audit-tail-checkpoint`), catching field edits, row deletions, row reordering, tail truncation, and full DB wipe/replacement.
   - **Honest Limitation:** Detects corruption and partial database tampering, but cannot defeat an adversary who already controls the active Windows Owner session and rewrites both the SQLCipher database and Windows Credential Manager simultaneously.
