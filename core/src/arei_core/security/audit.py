"""SQLCipher tamper-evident hash-chain audit logger with external DPAPI tail checkpoints.

Honest Threat Boundary (M1.2 Clarification):
Hash chaining + external DPAPI-protected tail checkpoints deterministically detect
mid-chain edits, row deletion, row reordering, end-of-log truncation, and full-DB
wipe/replacement against an independent checkpoint. However, they cannot prevent
compromise by an attacker who already holds full Owner-level Windows OS control and
can rewrite both the SQLCipher database and Windows Credential Manager simultaneously.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sqlcipher3

from arei_core.windows_bridge import CredentialVault

from .errors import AuditIntegrityError
from .keys import KeyHierarchyManager
from .redaction import SecretRedactor

GENESIS_HASH = "0" * 64
_VAULT_CHECKPOINT_KEY = "audit-tail-checkpoint"


def _canonical_payload_hash(prev_hash: str, row_fields: dict[str, Any]) -> str:
    canonical = json.dumps(row_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev_hash + "|" + canonical).encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only SQLCipher audit trail with full-chain + external checkpoint verification."""

    def __init__(
        self,
        *,
        db_path: Path,
        key_manager: KeyHierarchyManager,
        redactor: SecretRedactor,
        vault: CredentialVault | None = None,
        checkpoint_key_name: str = _VAULT_CHECKPOINT_KEY,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._keys = key_manager
        self._redactor = redactor
        self._vault = vault or CredentialVault(prefix="A-Rei:")
        self._checkpoint_key_name = checkpoint_key_name
        self._lock = threading.Lock()
        self._db_id = self._ensure_schema()

    def _connect(self) -> Any:
        dek_hex = self._keys.get_dek_audit_hex()
        conn = sqlcipher3.connect(str(self._db_path), check_same_thread=False)
        conn.execute(f"PRAGMA key = \"x'{dek_hex}'\"")
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def _checkpoint_hmac(self, db_id: str, seq: int, tail_hash: str) -> str:
        msg = f"{db_id}:{seq}:{tail_hash}".encode("utf-8")
        return hmac.new(self._keys.get_audit_checkpoint_key(), msg, hashlib.sha256).hexdigest()

    def _save_checkpoint(self, db_id: str, seq: int, tail_hash: str) -> None:
        payload = {
            "db_id": db_id,
            "seq": seq,
            "tail_hash": tail_hash,
            "hmac": self._checkpoint_hmac(db_id, seq, tail_hash),
        }
        self._vault.set_secret(
            self._checkpoint_key_name,
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        )

    def _load_checkpoint(self) -> dict[str, Any] | None:
        raw = self._vault.get_secret(self._checkpoint_key_name)
        if raw is None:
            return None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise AuditIntegrityError("External audit checkpoint payload is corrupted.") from exc
        if not isinstance(doc, dict) or not {"db_id", "seq", "tail_hash", "hmac"} <= set(doc):
            raise AuditIntegrityError("External audit checkpoint schema is invalid.")
        expected = self._checkpoint_hmac(str(doc["db_id"]), int(doc["seq"]), str(doc["tail_hash"]))
        if not hmac.compare_digest(expected, str(doc["hmac"])):
            raise AuditIntegrityError("CHECKPOINT_HMAC_INVALID: External audit checkpoint HMAC mismatch.")
        return doc

    def _ensure_schema(self) -> str:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_meta (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        db_id TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_events (
                        seq INTEGER PRIMARY KEY,
                        event_id TEXT UNIQUE NOT NULL,
                        timestamp_utc TEXT NOT NULL,
                        actor_type TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        plan_id TEXT,
                        action_type TEXT NOT NULL,
                        target_summary TEXT NOT NULL,
                        risk_tier TEXT NOT NULL,
                        autonomy_level INTEGER NOT NULL,
                        auth_tier_used TEXT NOT NULL,
                        policy_decision TEXT NOT NULL,
                        outcome_status TEXT NOT NULL,
                        snapshot_ref TEXT,
                        metadata_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    )
                    """
                )
                row = conn.execute("SELECT db_id FROM audit_meta WHERE id = 1").fetchone()
                if row is None:
                    db_id = secrets.token_hex(16)
                    conn.execute("INSERT INTO audit_meta (id, db_id) VALUES (1, ?)", (db_id,))
                    conn.commit()
                    return db_id
                conn.commit()
                return str(row[0])
            finally:
                conn.close()

    def append_event(
        self,
        *,
        actor_type: str,
        actor_id: str,
        action_type: str,
        target_summary: str,
        risk_tier: str,
        autonomy_level: int,
        auth_tier_used: str,
        policy_decision: str,
        outcome_status: str,
        plan_id: str | None = None,
        snapshot_ref: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Scrub inputs, append chained audit entry inside transaction, and update external checkpoint."""
        scrubbed_target = self._redactor.scrub_text(target_summary)
        scrubbed_meta = self._redactor.scrub_value(metadata or {})
        meta_json = json.dumps(scrubbed_meta, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        event_id = f"evt_{secrets.token_hex(12)}"
        ts_utc = datetime.now(timezone.utc).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                last = conn.execute(
                    "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if last is None:
                    next_seq = 0
                    prev_hash = GENESIS_HASH
                else:
                    next_seq = int(last[0]) + 1
                    prev_hash = str(last[1])

                fields = {
                    "seq": next_seq,
                    "event_id": event_id,
                    "timestamp_utc": ts_utc,
                    "actor_type": actor_type,
                    "actor_id": actor_id,
                    "plan_id": plan_id or "",
                    "action_type": action_type,
                    "target_summary": scrubbed_target,
                    "risk_tier": risk_tier,
                    "autonomy_level": int(autonomy_level),
                    "auth_tier_used": auth_tier_used,
                    "policy_decision": policy_decision,
                    "outcome_status": outcome_status,
                    "snapshot_ref": snapshot_ref or "",
                    "metadata_json": meta_json,
                }
                entry_hash = _canonical_payload_hash(prev_hash, fields)

                conn.execute(
                    """
                    INSERT INTO audit_events (
                        seq, event_id, timestamp_utc, actor_type, actor_id, plan_id,
                        action_type, target_summary, risk_tier, autonomy_level, auth_tier_used,
                        policy_decision, outcome_status, snapshot_ref, metadata_json,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_seq,
                        event_id,
                        ts_utc,
                        actor_type,
                        actor_id,
                        plan_id or "",
                        action_type,
                        scrubbed_target,
                        risk_tier,
                        int(autonomy_level),
                        auth_tier_used,
                        policy_decision,
                        outcome_status,
                        snapshot_ref or "",
                        meta_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                conn.commit()
                self._save_checkpoint(self._db_id, next_seq, entry_hash)
                return {**fields, "prev_hash": prev_hash, "entry_hash": entry_hash}
            finally:
                conn.close()

    def verify_chain(self) -> int:
        """Reconstruct full hash chain from seq=0 and cross-check external DPAPI tail checkpoint.

        Returns verified row count; raises AuditIntegrityError on any tamper or truncation.
        """
        with self._lock:
            ckpt = self._load_checkpoint()
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT seq, event_id, timestamp_utc, actor_type, actor_id, plan_id,
                           action_type, target_summary, risk_tier, autonomy_level, auth_tier_used,
                           policy_decision, outcome_status, snapshot_ref, metadata_json,
                           prev_hash, entry_hash
                    FROM audit_events
                    ORDER BY seq ASC
                    """
                ).fetchall()
            finally:
                conn.close()

        if not rows:
            if ckpt is not None:
                raise AuditIntegrityError(
                    "EMPTY_DB_AFTER_CHECKPOINT: Audit database is empty despite existing checkpoint."
                )
            return 0

        expected_prev = GENESIS_HASH
        last_seq = -1
        last_hash = GENESIS_HASH
        for expected_seq, r in enumerate(rows):
            seq = int(r[0])
            if seq != expected_seq:
                raise AuditIntegrityError(
                    f"SEQ_GAP_OR_REORDER: Expected seq={expected_seq}, got seq={seq}."
                )
            if str(r[15]) != expected_prev:
                raise AuditIntegrityError(
                    f"CHAIN_LINK_BROKEN at seq={seq}: prev_hash mismatch (deletion or reordering)."
                )
            fields = {
                "seq": seq,
                "event_id": r[1],
                "timestamp_utc": r[2],
                "actor_type": r[3],
                "actor_id": r[4],
                "plan_id": r[5] or "",
                "action_type": r[6],
                "target_summary": r[7],
                "risk_tier": r[8],
                "autonomy_level": int(r[9]),
                "auth_tier_used": r[10],
                "policy_decision": r[11],
                "outcome_status": r[12],
                "snapshot_ref": r[13] or "",
                "metadata_json": r[14],
            }
            recomputed = _canonical_payload_hash(expected_prev, fields)
            if not hmac.compare_digest(recomputed, str(r[16])):
                raise AuditIntegrityError(
                    f"HASH_MISMATCH at seq={seq}: audit entry content modified."
                )
            expected_prev = recomputed
            last_seq = seq
            last_hash = recomputed

        if ckpt is None:
            raise AuditIntegrityError("MISSING_CHECKPOINT: Audit rows exist without vault checkpoint.")
        if str(ckpt["db_id"]) != self._db_id:
            raise AuditIntegrityError("DB_IDENTITY_MISMATCH: Audit DB replaced without matching db_id.")
        if int(ckpt["seq"]) != last_seq or not hmac.compare_digest(str(ckpt["tail_hash"]), last_hash):
            raise AuditIntegrityError(
                f"TAIL_TRUNCATION_OR_MISMATCH: Expected tail seq={ckpt['seq']}, observed seq={last_seq}."
            )
        return len(rows)

    def refresh_checkpoint_hmac_after_recovery(self) -> None:
        """Re-sign existing tail checkpoint after recovery if DB chain verifies intact."""
        with self._lock:
            conn = self._connect()
            try:
                last = conn.execute(
                    "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
            finally:
                conn.close()
        if last is not None:
            self._save_checkpoint(self._db_id, int(last[0]), str(last[1]))
        self.verify_chain()

    def list_recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Read recent scrubbed audit rows for diagnostics/UI display."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT seq, event_id, timestamp_utc, actor_type, actor_id, action_type,
                           target_summary, risk_tier, autonomy_level, auth_tier_used,
                           policy_decision, outcome_status
                    FROM audit_events
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            finally:
                conn.close()
        return [
            {
                "seq": r[0],
                "event_id": r[1],
                "timestamp_utc": r[2],
                "actor_type": r[3],
                "actor_id": r[4],
                "action_type": r[5],
                "target_summary": r[6],
                "risk_tier": r[7],
                "autonomy_level": r[8],
                "auth_tier_used": r[9],
                "policy_decision": r[10],
                "outcome_status": r[11],
            }
            for r in rows
        ]
