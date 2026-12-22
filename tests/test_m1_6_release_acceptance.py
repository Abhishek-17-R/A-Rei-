"""M1.6 Release Acceptance, Packaging Verification, Security Regressions & Recovery Checks."""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from arei_core.security import (
    ActionRequest,
    AuditIntegrityError,
    AuditLogger,
    AuthorizationRequiredError,
    ConfirmationManager,
    InvalidTicketError,
    KeyHierarchyError,
    KeyHierarchyManager,
    PolicyDeniedError,
    PolicyEnforcementPoint,
    RecoveryCeremonyManager,
    RecoveryError,
    RiskTier,
    SecretRedactor,
    SessionRegistry,
)
from arei_core.windows_bridge import (
    ClientIdentityError,
    CredentialVault,
    NamedPipeASGITransportClient,
    get_owner_sid_string,
)


def _find_release_exe(repo_root: Path) -> Path:
    release_dir = repo_root / "apps" / "desktop" / "src-tauri" / "target" / "release"
    for name in ("A-Rei.exe", "desktop.exe"):
        p = release_dir / name
        if p.exists():
            return p
    exes = sorted(p for p in release_dir.glob("*.exe") if p.is_file())
    assert exes, f"No compiled Tauri release executable found in {release_dir}"
    return exes[0]


def test_release_executable_and_lockfile_packaging_gates() -> None:
    repo = Path(__file__).resolve().parents[1]
    release_exe = _find_release_exe(repo)
    assert release_exe.stat().st_size > 500_000

    # Lockfile must remain path-portable and CUDA/torch/nvidia-free
    lock_text = (repo / "core" / "requirements-phase1.lock.txt").read_text(encoding="utf-8")
    req_lines = [
        ln.strip()
        for ln in lock_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert req_lines
    assert not any(ln.startswith("-e ") or "c:\\projects" in ln.lower() for ln in req_lines)
    for forbidden in ("nvidia", "cuda", "triton", "torch"):
        assert forbidden not in "\n".join(req_lines).lower()

    footprint_path = repo / "docs" / "phase1" / "m1_6_footprint.json"
    assert footprint_path.exists()
    fp = json.loads(footprint_path.read_text(encoding="utf-8"))
    assert fp["cpu_only_dependency_gate"]["forbidden_gpu_packages"] == []
    assert fp["footprint_summary"]["within_20_gb_target"] is True
    assert fp["footprint_summary"]["mandatory_phase1_installed_gib"] < 5.0


def test_release_exe_allowlist_startup_gate(tmp_path: Path) -> None:
    """Verify areid pinned to compiled Tauri release exe starts cleanly and blocks other exes."""
    repo = Path(__file__).resolve().parents[1]
    release_exe = _find_release_exe(repo)
    pipe_name = rf"\\.\pipe\arei-m16-{get_owner_sid_string()}-{secrets.token_hex(6)}"
    bootstrap = secrets.token_bytes(32)
    vault_prefix = f"A-Rei-Test-M16-Exe-{secrets.token_hex(4)}:"

    import os

    env = dict(os.environ)
    env["AREI_PIPE_BOOTSTRAP_HEX"] = bootstrap.hex()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "arei_core.runtime.daemon",
            "--data-dir",
            str(tmp_path / "data"),
            "--pipe-name",
            pipe_name,
            "--vault-prefix",
            vault_prefix,
            "--allowed-exe",
            str(release_exe),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc.stdout is not None
        ready = json.loads(proc.stdout.readline().strip())
        assert ready["status"] == "ready"

        # Test runner (python.exe) is NOT the compiled release exe -> must be rejected by GetNamedPipeClientProcessId
        client = NamedPipeASGITransportClient(pipe_name, bootstrap)
        try:
            with pytest.raises(ClientIdentityError, match="ClientIdentityError"):
                client.connect()
        finally:
            client.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_security_regression_envelope_tamper_recovery_and_ticket_forgery(tmp_path: Path) -> None:
    vault = CredentialVault(prefix=f"A-Rei-Test-M16-Sec-{secrets.token_hex(4)}:")
    redactor = SecretRedactor()
    try:
        keys = KeyHierarchyManager(data_dir=tmp_path / "keys", vault=vault)
        rec = RecoveryCeremonyManager(key_manager=keys, redactor=redactor)
        info = rec.begin_onboarding()
        mrk = str(info["recovery_key_one_time"])
        rec.complete_onboarding(reentered_recovery_key=mrk, offline_acknowledged=True)

        audit = AuditLogger(db_path=tmp_path / "audit.db", key_manager=keys, redactor=redactor, vault=vault)
        sessions = SessionRegistry()
        confirmations = ConfirmationManager()
        pep = PolicyEnforcementPoint(
            audit_logger=audit,
            redactor=redactor,
            sessions=sessions,
            confirmations=confirmations,
        )

        # Regression 1: Forged ticket signature rejected
        sess = sessions.create_session()
        real_ticket = pep.evaluate_and_issue(
            ActionRequest("owner", "owner", "chat.local"),
            session_id=sess.session_id,
        )
        forged = type(real_ticket)(
            ticket_id=real_ticket.ticket_id,
            nonce=real_ticket.nonce,
            actor_type=real_ticket.actor_type,
            actor_id=real_ticket.actor_id,
            workspace_id=real_ticket.workspace_id,
            action_type=real_ticket.action_type,
            target_digest=real_ticket.target_digest,
            risk_tier=real_ticket.risk_tier,
            autonomy_level=real_ticket.autonomy_level,
            auth_tier_used=real_ticket.auth_tier_used,
            issued_at=real_ticket.issued_at,
            expires_at=real_ticket.expires_at,
            incognito=real_ticket.incognito,
            signature_hex="0" * 64,
        )
        with pytest.raises(InvalidTicketError):
            pep.tickets.verify_and_consume(forged, actor_id="owner", action_type="chat.local")

        # Regression 2: Corrupting external vault checkpoint is caught fail-closed
        vault.set_secret("audit-tail-checkpoint", b'{"db_id":"fake","seq":0,"tail_hash":"0","hmac":"bad"}')
        with pytest.raises(AuditIntegrityError, match="CHECKPOINT_HMAC_INVALID"):
            audit.verify_chain()
        audit.refresh_checkpoint_hmac_after_recovery()
        assert audit.verify_chain() >= 1

        # Regression 3: Tampering recovery envelope triggers fail-closed RecoveryError before corrupting keys
        env_path = tmp_path / "keys" / "recovery_wrapped_ork.json"
        orig_env = env_path.read_text(encoding="utf-8")
        doc = json.loads(orig_env)
        doc["ciphertext_b64"] = "AAAA" + doc["ciphertext_b64"][4:]
        env_path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(KeyHierarchyError):
            rec.execute_recovery(recovery_key=mrk, step_up_verified=True)

        # Restore envelope -> execute full DPAPI loss recovery cleanly
        env_path.write_text(orig_env, encoding="utf-8")
        vault.delete_secret("ork-dpapi")
        keys.lock_memory()
        revoked = rec.execute_recovery(
            recovery_key=mrk,
            step_up_verified=True,
            sessions=sessions,
            audit_logger=audit,
        )
        assert revoked == 1
        assert sessions.is_revoked(sess.session_id) is True
        assert audit.verify_chain() >= 2

        # Regression 4: Attempting R4 with L3 autonomy & no Tier 3 confirmation fails closed
        with pytest.raises((AuthorizationRequiredError, PolicyDeniedError)):
            pep.evaluate_and_issue(
                ActionRequest(
                    "agent",
                    "coder",
                    "security.policy_change",
                    proposed_risk=RiskTier.R1,
                ),
            )
    finally:
        for k in vault.list_keys():
            vault.delete_secret(k)
