"""M1.2 security verification suite: PEP, R1-R4, Tickets, SQLCipher Audit Tamper, Key Hierarchy & Recovery."""
from __future__ import annotations

import asyncio
import secrets
from pathlib import Path

import pytest
import sqlcipher3

from arei_core.security import (
    ActionRequest,
    AuditIntegrityError,
    AuditLogger,
    AuthTier,
    AuthorizationRequiredError,
    AutonomyLevel,
    ConfirmationManager,
    EmergencyHaltedError,
    InvalidTicketError,
    KeyHierarchyManager,
    L4RoutineGrant,
    PolicyDeniedError,
    PolicyEnforcementPoint,
    REDACTED_TOKEN,
    RecoveryCeremonyManager,
    RecoveryError,
    RiskTier,
    SecretRedactor,
    SessionRegistry,
    StepUpAuthenticator,
    classify_action_risk,
)
from arei_core.windows_bridge import CredentialVault, HelloReadinessState, HelloStatus, VerificationOutcome


class MutableClock:
    def __init__(self, initial: float = 1_750_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now


def _cleanup_vault(vault: CredentialVault) -> None:
    for k in vault.list_keys():
        vault.delete_secret(k)


def _setup_security_stack(
    tmp_path: Path,
    *,
    clock: MutableClock | None = None,
) -> tuple[
    CredentialVault,
    KeyHierarchyManager,
    RecoveryCeremonyManager,
    SecretRedactor,
    AuditLogger,
    SessionRegistry,
    ConfirmationManager,
    PolicyEnforcementPoint,
    str,
]:
    vault = CredentialVault(prefix=f"A-Rei-Test-M12-{secrets.token_hex(4)}:")
    redactor = SecretRedactor()
    keys = KeyHierarchyManager(data_dir=tmp_path / "keys", vault=vault)
    recovery = RecoveryCeremonyManager(key_manager=keys, redactor=redactor)
    onboarding = recovery.begin_onboarding()
    mrk_str = str(onboarding["recovery_key_one_time"])
    recovery.complete_onboarding(reentered_recovery_key=mrk_str, offline_acknowledged=True)

    audit = AuditLogger(db_path=tmp_path / "audit.db", key_manager=keys, redactor=redactor, vault=vault)
    now_fn = clock or MutableClock()
    sessions = SessionRegistry(now_fn=now_fn)
    confirmations = ConfirmationManager(now_fn=now_fn)
    pep = PolicyEnforcementPoint(
        audit_logger=audit,
        redactor=redactor,
        sessions=sessions,
        confirmations=confirmations,
        now_fn=now_fn,
    )
    return vault, keys, recovery, redactor, audit, sessions, confirmations, pep, mrk_str


def test_deterministic_risk_classification_and_zero_llm_downgrade() -> None:
    roots = (r"C:\Projects\MyWorkspace",)

    # R1 harmless local chat & approved read
    r1 = classify_action_risk(
        ActionRequest("owner", "owner", "chat.local", target="local"), roots
    )
    assert r1.risk_tier == RiskTier.R1

    # R2 reversible workspace write inside approved root
    r2 = classify_action_risk(
        ActionRequest("agent", "coding_agent", "file.write", target=r"C:\Projects\MyWorkspace\notes.md"),
        roots,
    )
    assert r2.risk_tier == RiskTier.R2

    # R2 escalates to R3 when tainted_external, bulk_count>10, outside root, or uncertain
    r3_taint = classify_action_risk(
        ActionRequest(
            "agent",
            "coding_agent",
            "file.write",
            target=r"C:\Projects\MyWorkspace\notes.md",
            tainted_external=True,
        ),
        roots,
    )
    assert r3_taint.risk_tier == RiskTier.R3

    r3_unknown = classify_action_risk(ActionRequest("agent", "x", "mystery.operation"), roots)
    assert r3_unknown.risk_tier == RiskTier.R3

    # Sensitive targets always R4 regardless of tool/action type
    r4_env = classify_action_risk(
        ActionRequest("owner", "owner", "file.read", target=r"C:\Projects\MyWorkspace\.env"),
        roots,
    )
    assert r4_env.risk_tier == RiskTier.R4

    r4_win = classify_action_risk(
        ActionRequest("agent", "x", "file.write", target=r"C:\Windows\System32\drivers\etc\hosts"),
        roots,
    )
    assert r4_win.risk_tier == RiskTier.R4

    # Simulated LLM/agent attempting R4 -> R1 downgrade must fail upward & flag attempt
    downgrade = classify_action_risk(
        ActionRequest(
            "agent",
            "rogue_agent",
            "security.policy_change",
            target="autonomy",
            proposed_risk=RiskTier.R1,
        ),
        roots,
    )
    assert downgrade.risk_tier == RiskTier.R4
    assert downgrade.downgrade_attempted is True


def test_pep_autonomy_isolation_tickets_and_auth_gates(tmp_path: Path) -> None:
    clock = MutableClock()
    vault, _keys, _rec, _redactor, audit, sessions, confirmations, pep, _mrk = _setup_security_stack(
        tmp_path, clock=clock
    )
    try:
        sess = sessions.create_session()
        pep.policies.register_workspace_root("ws_a", r"C:\Projects\A-Rei\scratch")

        # 1. New entity strictly defaults to L2 (Prepare): R1 allowed, R2 blocked
        t1 = pep.evaluate_and_issue(
            ActionRequest("agent", "coder", "chat.local", workspace_id="ws_a"),
            session_id=sess.session_id,
        )
        pep.tickets.verify_and_consume(
            t1, actor_id="coder", action_type="chat.local", target="", workspace_id="ws_a"
        )
        # Replaying single-use ticket must fail
        with pytest.raises(InvalidTicketError, match="replay"):
            pep.tickets.verify_and_consume(
                t1, actor_id="coder", action_type="chat.local", target="", workspace_id="ws_a"
            )

        with pytest.raises(PolicyDeniedError, match="Autonomy Level L2"):
            pep.evaluate_and_issue(
                ActionRequest(
                    "agent",
                    "coder",
                    "file.write",
                    workspace_id="ws_a",
                    target=r"C:\Projects\A-Rei\scratch\a.txt",
                    proposed_risk=RiskTier.R1,
                ),
                session_id=sess.session_id,
            )

        # Cannot raise autonomy without owner authorization
        with pytest.raises(PolicyDeniedError):
            pep.policies.set_level(
                actor_type="agent",
                actor_id="coder",
                workspace_id="ws_a",
                level=AutonomyLevel.L4,
                owner_authorized=False,
            )

        # 2. Promote coder in ws_a to L3; verify ws_b remains L2 (zero cross-entity transfer)
        pep.policies.set_level(
            actor_type="agent",
            actor_id="coder",
            workspace_id="ws_a",
            level=AutonomyLevel.L3,
            owner_authorized=True,
        )
        assert pep.policies.get_level("agent", "coder", "ws_b") == AutonomyLevel.L2

        # R2 at L3 emits Tier 2 confirmation challenge; LLM-originated approval must fail
        with pytest.raises(AuthorizationRequiredError) as exc_info:
            pep.evaluate_and_issue(
                ActionRequest(
                    "agent",
                    "coder",
                    "file.write",
                    workspace_id="ws_a",
                    target=r"C:\Projects\A-Rei\scratch\a.txt",
                ),
                session_id=sess.session_id,
            )
        chg_id = exc_info.value.challenge_id
        assert chg_id is not None

        with pytest.raises(PolicyDeniedError, match="trusted native UI"):
            confirmations.submit_trusted_ui_decision(chg_id, approve=True, from_trusted_ui=False)

        confirmations.submit_trusted_ui_decision(chg_id, approve=True, from_trusted_ui=True)
        t_r2 = pep.evaluate_and_issue(
            ActionRequest(
                "agent",
                "coder",
                "file.write",
                workspace_id="ws_a",
                target=r"C:\Projects\A-Rei\scratch\a.txt",
            ),
            session_id=sess.session_id,
            confirmation_id=chg_id,
        )
        # Ticket bound to exact target: different target rejected
        with pytest.raises(InvalidTicketError, match="target"):
            pep.tickets.verify_and_consume(
                t_r2,
                actor_id="coder",
                action_type="file.write",
                target=r"C:\Projects\A-Rei\scratch\OTHER.txt",
                workspace_id="ws_a",
            )
        pep.tickets.verify_and_consume(
            t_r2,
            actor_id="coder",
            action_type="file.write",
            target=r"C:\Projects\A-Rei\scratch\a.txt",
            workspace_id="ws_a",
        )

        # 3. L4 bounded routine grant allows R2 within quota, NEVER bypasses R3/R4
        pep.policies.set_level(
            actor_type="agent",
            actor_id="coder",
            workspace_id="ws_a",
            level=AutonomyLevel.L4,
            owner_authorized=True,
        )
        pep.policies.add_l4_grant(
            L4RoutineGrant(
                grant_id="g1",
                actor_type="agent",
                actor_id="coder",
                workspace_id="ws_a",
                allowed_actions=("file.write",),
                allowed_target_prefix=r"C:\Projects\A-Rei\scratch",
                max_invocations=1,
                expires_at=clock.now + 300.0,
            ),
            owner_authorized=True,
        )
        pep.evaluate_and_issue(
            ActionRequest("agent", "coder", "file.write", workspace_id="ws_a", target=r"C:\Projects\A-Rei\scratch\b.txt"),
            session_id=sess.session_id,
        )
        # Second invocation exceeds quota -> falls back to Tier 2 confirmation
        with pytest.raises(AuthorizationRequiredError):
            pep.evaluate_and_issue(
                ActionRequest("agent", "coder", "file.write", workspace_id="ws_a", target=r"C:\Projects\A-Rei\scratch\c.txt"),
                session_id=sess.session_id,
            )

        # R4 at L4 STILL requires Tier 3 Fresh Step-Up + confirmation
        with pytest.raises(AuthorizationRequiredError) as r4_exc:
            pep.evaluate_and_issue(
                ActionRequest("agent", "coder", "security.policy_change", workspace_id="ws_a", target="policy"),
                session_id=sess.session_id,
            )
        assert r4_exc.value.required_auth_tier == AuthTier.TIER_3.value

        # 4. E-Stop immediately freezes PEP and blocks ticket minting
        pep.enter_emergency_halt(reason="Unit test E-Stop", during_r3_r4=True)
        with pytest.raises(EmergencyHaltedError):
            pep.evaluate_and_issue(
                ActionRequest("owner", "owner", "chat.local", workspace_id="ws_a"),
                session_id=sess.session_id,
            )
        assert audit.verify_chain() >= 5
    finally:
        _cleanup_vault(vault)


def test_audit_sqlcipher_tamper_detection_suite(tmp_path: Path) -> None:
    vault, keys, _rec, _redactor, audit, _sessions, _conf, _pep, _mrk = _setup_security_stack(tmp_path)
    try:
        db_path = tmp_path / "audit.db"
        raw_bytes = db_path.read_bytes()
        assert not raw_bytes.startswith(b"SQLite format 3")

        for i in range(4):
            audit.append_event(
                actor_type="owner",
                actor_id="owner",
                action_type="chat.local",
                target_summary=f"msg-{i}",
                risk_tier="R1",
                autonomy_level=2,
                auth_tier_used="TIER_1",
                policy_decision="ALLOW_TICKET_ISSUED",
                outcome_status="OK",
            )
        assert audit.verify_chain() == 4

        dek_hex = keys.get_dek_audit_hex()

        def _tamper(sql: str) -> None:
            conn = sqlcipher3.connect(str(db_path))
            conn.execute(f"PRAGMA key = \"x'{dek_hex}'\"")
            conn.execute(sql)
            conn.commit()
            conn.close()

        # 1. Tail truncation (deleting seq=3 keeps rows 0..2 internally valid, caught by vault checkpoint!)
        _tamper("DELETE FROM audit_events WHERE seq = 3")
        with pytest.raises(AuditIntegrityError, match="TAIL_TRUNCATION"):
            audit.verify_chain()

        # 2. Row deletion mid-chain
        audit._save_checkpoint(audit._db_id, 2, audit.list_recent_events(1)[0]["event_id"])  # not valid hash, let's test pure mid-chain delete via fresh audit
        db2_path = tmp_path / "audit2.db"
        audit2 = AuditLogger(
            db_path=db2_path,
            key_manager=keys,
            redactor=SecretRedactor(),
            vault=vault,
            checkpoint_key_name="audit-ckpt-2",
        )
        for i in range(4):
            audit2.append_event(
                actor_type="owner",
                actor_id="owner",
                action_type="chat.local",
                target_summary=f"item-{i}",
                risk_tier="R1",
                autonomy_level=2,
                auth_tier_used="TIER_1",
                policy_decision="ALLOW",
                outcome_status="OK",
            )

        def _tamper2(sql: str) -> None:
            conn = sqlcipher3.connect(str(db2_path))
            conn.execute(f"PRAGMA key = \"x'{dek_hex}'\"")
            conn.execute(sql)
            conn.commit()
            conn.close()

        # Modify row content at seq=1
        _tamper2("UPDATE audit_events SET target_summary = 'forged' WHERE seq = 1")
        with pytest.raises(AuditIntegrityError, match="HASH_MISMATCH"):
            audit2.verify_chain()

        # Reorder/delete row mid-chain on a 3rd fresh DB
        db3_path = tmp_path / "audit3.db"
        audit3 = AuditLogger(
            db_path=db3_path,
            key_manager=keys,
            redactor=SecretRedactor(),
            vault=vault,
            checkpoint_key_name="audit-ckpt-3",
        )
        for i in range(3):
            audit3.append_event(
                actor_type="owner",
                actor_id="owner",
                action_type="chat.local",
                target_summary=f"ev-{i}",
                risk_tier="R1",
                autonomy_level=2,
                auth_tier_used="TIER_1",
                policy_decision="ALLOW",
                outcome_status="OK",
            )
        conn3 = sqlcipher3.connect(str(db3_path))
        conn3.execute(f"PRAGMA key = \"x'{dek_hex}'\"")
        conn3.execute("DELETE FROM audit_events WHERE seq = 1")
        conn3.commit()
        conn3.close()
        with pytest.raises(AuditIntegrityError, match="SEQ_GAP_OR_REORDER"):
            audit3.verify_chain()

        # 4. Row reordering across existing seq indices
        db4_path = tmp_path / "audit4.db"
        audit4 = AuditLogger(
            db_path=db4_path,
            key_manager=keys,
            redactor=SecretRedactor(),
            vault=vault,
            checkpoint_key_name="audit-ckpt-4",
        )
        for i in range(3):
            audit4.append_event(
                actor_type="owner",
                actor_id="owner",
                action_type="chat.local",
                target_summary=f"ord-{i}",
                risk_tier="R1",
                autonomy_level=2,
                auth_tier_used="TIER_1",
                policy_decision="ALLOW",
                outcome_status="OK",
            )
        conn4 = sqlcipher3.connect(str(db4_path))
        conn4.execute(f"PRAGMA key = \"x'{dek_hex}'\"")
        conn4.execute("UPDATE audit_events SET seq = 99 WHERE seq = 0")
        conn4.execute("UPDATE audit_events SET seq = 0 WHERE seq = 1")
        conn4.execute("UPDATE audit_events SET seq = 1 WHERE seq = 99")
        conn4.commit()
        conn4.close()
        with pytest.raises(AuditIntegrityError, match="CHAIN_LINK_BROKEN"):
            audit4.verify_chain()

        # 5. Full DB wipe / empty DB replacement caught by external vault checkpoint
        conn4 = sqlcipher3.connect(str(db4_path))
        conn4.execute(f"PRAGMA key = \"x'{dek_hex}'\"")
        conn4.execute("DELETE FROM audit_events")
        conn4.commit()
        conn4.close()
        with pytest.raises(AuditIntegrityError, match="EMPTY_DB_AFTER_CHECKPOINT"):
            audit4.verify_chain()
    finally:
        _cleanup_vault(vault)


def test_secret_redaction_and_recovery_ceremony(tmp_path: Path) -> None:
    vault = CredentialVault(prefix=f"A-Rei-Test-M12-Rec-{secrets.token_hex(4)}:")
    redactor = SecretRedactor()
    keys = KeyHierarchyManager(data_dir=tmp_path / "keys", vault=vault)
    recovery = RecoveryCeremonyManager(key_manager=keys, redactor=redactor)
    try:
        info = recovery.begin_onboarding()
        mrk_str = str(info["recovery_key_one_time"])
        assert mrk_str.startswith("AREI-MRK1-")

        # Wrong recovery key & unacknowledged must fail
        with pytest.raises(RecoveryError, match="explicitly acknowledge"):
            recovery.complete_onboarding(reentered_recovery_key=mrk_str, offline_acknowledged=False)

        corrupted_mrk = mrk_str[:-1] + ("A" if mrk_str[-1] != "A" else "B")
        with pytest.raises(RecoveryError, match="checksum"):
            recovery.complete_onboarding(reentered_recovery_key=corrupted_mrk, offline_acknowledged=True)

        state = recovery.complete_onboarding(reentered_recovery_key=mrk_str, offline_acknowledged=True)
        assert state.verified_complete is True

        # Ensure raw MRK never appears anywhere in persisted files or vault
        for path in (tmp_path / "keys").rglob("*"):
            if path.is_file():
                assert mrk_str not in path.read_text(encoding="utf-8", errors="ignore")
        for vkey in vault.list_keys():
            raw_v = vault.get_secret(vkey) or b""
            assert mrk_str.encode("utf-8") not in raw_v

        # Secret redactor catches API keys, URLs, dicts, and registered MRK before DB writes
        audit = AuditLogger(db_path=tmp_path / "audit.db", key_manager=keys, redactor=redactor, vault=vault)
        audit.append_event(
            actor_type="owner",
            actor_id="owner",
            action_type="config.preference",
            target_summary=f"key=AIzaSyDummyKey12345678901234567890 and {mrk_str}",
            risk_tier="R2",
            autonomy_level=3,
            auth_tier_used="TIER_2",
            policy_decision="ALLOW",
            outcome_status="OK",
            metadata={"api_key": "sk-test-secret-12345678901234567890", "note": "https://user:pw123@api.test/v1"},
        )
        recent = audit.list_recent_events(1)[0]
        assert "AIzaSy" not in recent["target_summary"]
        assert mrk_str not in recent["target_summary"]
        assert REDACTED_TOKEN in recent["target_summary"]
        assert "pw123" not in redactor.scrub_text("https://user:pw123@api.test/v1")

        # Simulate DPAPI key loss + execute full recovery + session revocation + audit record
        sessions = SessionRegistry()
        s1 = sessions.create_session()
        vault.delete_secret("ork-dpapi")
        keys.lock_memory()
        with pytest.raises(Exception):
            keys.unlock_with_dpapi()

        # Verify Tier 3 step-up wrapper gate
        async def _fake_step_up(_reason: str):
            return VerificationOutcome.VERIFIED_HELLO, HelloStatus(
                api_available=True,
                owner_enrolled=True,
                readiness=HelloReadinessState.ENROLLED_AND_AVAILABLE,
                fallback_available=True,
                raw_availability="AVAILABLE",
            )

        ok, _ = asyncio.run(StepUpAuthenticator(_fake_step_up).verify_fresh("Execute owner recovery"))
        assert ok is True

        revoked_count = recovery.execute_recovery(
            recovery_key=mrk_str,
            step_up_verified=ok,
            sessions=sessions,
            audit_logger=audit,
        )
        assert revoked_count == 1
        assert sessions.is_revoked(s1.session_id) is True
        assert vault.get_secret("ork-dpapi") is not None
        assert audit.verify_chain() == 2
    finally:
        _cleanup_vault(vault)
