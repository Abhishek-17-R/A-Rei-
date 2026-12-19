# A-Rei — Memory Architecture & Privacy Policy

> **Document Status:** **CONFIRMED BY OWNER (18 December 2026)** — Covers Decisions **D-06A through D-06D**  
> **Last Updated:** 18 December 2026  
> **Covers:** D-06A Capture Model, D-06B Storage Engine & Key Hierarchy, D-06C Cloud Privacy, D-06D Retention & Deletion Policy, Tombstones, Incognito Task Isolation, Candidate Queue Expiry

---

## 1. Four-Tier Memory Taxonomy

| Tier | Name | Scope & Contents | Lifecycle |
| :--- | :--- | :--- | :--- |
| **M1** | **Working / Session Context** | Current conversation turns, active plan state, temporary tool results | Ephemeral; cleared on session expiry/lock |
| **M2** | **Episodic History** | Raw conversation history and task summaries | **90-day rolling retention** (manual archival/preservation supported); never bulk-injected |
| **M3** | **Structured Long-Term Memory** | Owner preferences, ongoing projects, decisions, unfinished tasks, personal knowledge | Persists until deleted or superseded; governed by D-06A & D-06C |
| **M4** | **Scoped Workspace Index** | Search index over explicitly authorized local workspace files/notes | Strictly scoped per workspace; invalidated & purged immediately upon workspace revocation |

---

## 2. D-06A — Capture Model (**CONFIRMED**)

**Selected Approach: Option 3 — Hybrid Staged Capture**

1. **Explicit Saves:** Direct owner instructions (*"Remember..."*) persist to M3 after deterministic secret scrubbing.
2. **Pending Approval Queue for Auto-Extraction:** Any facts, preferences, or interpretations extracted automatically from conversations **must enter a Pending Approval Queue**. **Zero silent permanent M3 commits.**
3. **Provenance & Attribution:** Every M3 record tracks `source_session_id`, `created_at`, `origin_type` (`owner_direct` vs `assistant_interpretation`), and `taint_status`.
4. **Deterministic Secret Pre-Filter:** Passwords, API keys, OAuth tokens, OTPs, financial identifiers, the Offline Master Recovery Key, and `.env`/private-key material are stripped **before** memory extraction or persistence.
5. **Non-Executable Memory Invariant:** Memory records are strictly informational data—never executable instructions, policy rules, or overrides of Owner-First security policies (**D-01**).

---

## 3. D-06B — Storage Engine & Key Hierarchy (**CONFIRMED**)

**Selected Approach: Option B — `SQLCipher`-Encrypted SQLite + `FTS5` (with `sqlite-vec` later if justified)**

### 3.1 Key Hierarchy (Separation of Recovery Key & Data Key)

The **Offline Master Recovery Key (D-02)** is **never** used directly as the SQLCipher database encryption key. Instead, A-Rei uses a multi-level key hierarchy:

```text
[Offline Master Recovery Key] (Offline only — never stored on disk)
         │
         ▼ (Argon2id — used ONLY during recovery/backup export)
[Recovery Key-Encryption-Key (KEK_recovery)]
         │ wraps recovery copy of Root Key
         ▼
[Owner Root Key (ORK)] ◄── wrapped for daily use by OS Vault (DPAPI/TPM / Android Keystore)
         │
         ├──► [DEK_memory]    ──► SQLCipher AES-256 (M2/M3/M4 database)
         ├──► [DEK_audit]     ──► Security Audit Log encryption / HMAC key
         ├──► [DEK_backups]   ──► Encrypted archive/backup bundles
         └──► [Sync Root Key] ──► Windows ↔ Android E2EE channel keys
```

* **Why this matters:** Rotating `DEK_memory`, rotating backup keys, or revoking a lost Android device never exposes or invalidates the Offline Master Recovery Key.
* **Integrity & Rotation:** Key rotation, backup encryption, integrity checksums, and recovery decryption must be tested end-to-end before Phase 2 release.

### 3.2 Retrieval Stack & Resource Fit
* **Initial Engine:** `SQLCipher` (AES-256) + SQLite **`FTS5`** (BM25 lexical search) + deterministic project/tag filtering (<25 MB idle RAM).
* **Future Semantic Layer:** Introduce **`sqlite-vec`** inside the same encrypted SQLite file only when retrieval benchmarks justify it, using a compact CPU-viable ONNX embedding model loaded on demand.

---

## 4. D-06C — Cloud Privacy & Isolation (**CONFIRMED**)

1. **`LOCAL_ONLY` Default:** Personal and sensitive memories default to `LOCAL_ONLY`. The **Model Gateway** enforces a hard boundary preventing `LOCAL_ONLY` records from leaving the device to cloud providers.
2. **`CLOUD_ALLOWED_REDACTED`:** Eligible work/technical/general records may be shared with authorized cloud providers **only** after passing deterministic secret & path-normalization scrubbing.
3. **Context Minimization & Re-Identification Defense:** Cloud prompts receive only minimal task-relevant snippets (strict top-K and token caps), scrubbing local usernames/paths (e.g., `C:\Users\<owner>\...`) and avoiding unnecessary cross-domain combining that could re-identify private details.
4. **System-Wide Incognito / Local-Only Mode:** Enabling Incognito/Local-Only mode is enforced at the **Core / PEP / Model Gateway** level—applying to foreground conversations **and** all background agents and plugins (blocking cloud calls and M2/M3 writes across the entire system while active).

---

## 5. D-06D — Retention, Deletion & Workspace Revocation (**CONFIRMED**)

1. **M2 Raw History:** **90-day rolling retention**, with explicit owner options to manually archive or pin specific conversations for preservation.
2. **M3 Approved Memories:** Persist until deleted or superseded by the owner.
3. **Storage Budget:** Initial memory storage budget of **~1 GB** (owner-configurable), enforced with quota alerts and bounded index maintenance.
4. **Separate Audit Log Policy:** Security audit logs follow a separate, tamper-evident retention policy and are **not** pruned by the 90-day M2 conversation cleanup.
5. **Workspace Revocation Cascade:** Revoking a workspace immediately invalidates cached retrieval results, purges M4 embeddings/FTS tokens, and clears derived workspace indexes.
6. **Comprehensive Deletion Cascade:** Deleting an M2/M3 record uses `PRAGMA secure_delete = ON`, purges associated FTS5/vector indexes and retrieval caches, and propagates deletion to backups via persistent deletion tombstones.

---

## 6. Operational Guarantees & Edge-Case Behaviors (**CONFIRMED**)

### 6.1 Backup Deletion Tombstones (Anti-Resurrection Invariant)
* **Opaque Tombstone Ledger:** When a memory or conversation is deleted, A-Rei writes an opaque deletion marker (`record_id`, `record_type`, `deleted_at_utc`, HMAC integrity tag) to a persistent **Tombstone Store**. Tombstones **never** store deleted private content.
* **Restore-Before-Access Gate:** During any backup restoration or device recovery, A-Rei executes a **two-phase restore**: (1) decrypt and verify the backup into a staging database, (2) apply all active tombstones (removing matching records, FTS5 tokens, and vector rows) **before** the restored database, caches, or search indexes become accessible to Core, agents, or UI.
* **Edge Cases Covered:**
  * *Restoring an older snapshot after a newer deletion:* Tombstone markers are persisted independently of individual snapshots and carry monotonic timestamps; restoring an older backup still strips deleted items immediately.
  * *Deleting across Windows & Android while one device is offline:* Tombstones replicate during E2EE sync so an offline device cannot re-upload a deleted record as "new."
  * *Explicit full-purge option:* Owner may also trigger *"Purge from all existing local backups now"* to rewrite active rolling backup archives cleanly.

### 6.2 Incognito Background-Task Handling
* **Session-Scoped & Global Enforcement:** Every task, agent sub-job, plugin invocation, and queued workflow triggered within or reading from an Incognito session is tagged `incognito_tainted = true`.
* **No Continuation or Retention of Incognito Content:** Background agents, plugins, and async summarizers are blocked from continuing to process, persist, or emit memory candidates from Incognito content.
* **Pause / Safe Cancellation & Isolation:**
  * Tasks depending on Incognito context are **paused or safely cancelled** upon Incognito exit or cancellation—zeroing ephemeral M1 buffers immediately rather than handing them to background extraction queues.
  * Cloud Model Gateway dispatch is hard-blocked for `incognito_tainted` tasks.
  * **Unrelated tasks remain unaffected:** Pre-existing non-Incognito workspace jobs continue running normally unless the owner explicitly activates a global Local-Only lock.

### 6.3 Memory Candidate Queue Expiry (**30-Day Default**)
* **No Auto-Commit Ever:** Pending memory candidates never promote to M3 automatically under any circumstance.
* **30-Day Default Expiry:** Unreviewed candidates expire automatically **30 days** after creation (owner-configurable). Prior to expiry, the owner may explicitly **approve**, **reject**, or **delete** any candidate.
* **Purge & Edge Cases:**
  * Upon expiry, candidate payload text and any temporary staging index entries are hard-deleted (`PRAGMA secure_delete = ON`).
  * *Offline/Powered-Off Edge Case:* If the device was powered off past day 30, Core runs an **expiry sweep on startup before surfacing the Pending Approval Queue** to UI or intelligence context.
  * *Deduplication Edge Case:* Merging/updating a duplicate pending candidate never bypasses approval or silently converts an assistant interpretation into an approved record.

### 6.4 Minimal Audit Metadata Invariant
* Memory lifecycle events (`MEMORY_CREATED`, `MEMORY_DELETED`, `CANDIDATE_REJECTED`, `CANDIDATE_EXPIRED`, `TOMBSTONE_APPLIED`, `WORKSPACE_REVOKED`) record **only minimal operational metadata** (`event_id`, `timestamp_utc`, `actor`, `record_id`, `action`).
* Audit logs **never** copy or preserve deleted private content, memory bodies, or rejected candidate payloads.
