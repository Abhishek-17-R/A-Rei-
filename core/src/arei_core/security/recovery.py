"""Option A Offline Master Recovery Key onboarding ceremony and recovery protocol."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass

from arei_core.windows_bridge import zero_bytearray

from .audit import AuditLogger
from .auth import SessionRegistry
from .errors import RecoveryError
from .keys import KeyHierarchyManager
from .redaction import SecretRedactor
from .risk import AuthTier, AutonomyLevel, RiskTier

_MRK_PREFIX = "AREI-MRK1"


def format_recovery_key(raw_32_bytes: bytes | bytearray) -> str:
    """Encode 256-bit key + 24-bit SHA-256 checksum into grouped Base32 segments."""
    if len(raw_32_bytes) != 32:
        raise RecoveryError("Recovery key material must be exactly 32 bytes.")
    checksum = hashlib.sha256(bytes(raw_32_bytes)).digest()[:3]
    payload = bytes(raw_32_bytes) + checksum  # 35 bytes -> exact 56 Base32 chars (no '=' padding)
    b32 = base64.b32encode(payload).decode("ascii").rstrip("=")
    groups = [b32[i : i + 4] for i in range(0, len(b32), 4)]
    return f"{_MRK_PREFIX}-" + "-".join(groups)


def parse_recovery_key(formatted: str) -> bytearray:
    """Parse and checksum-verify formatted Offline Master Recovery Key into a mutable bytearray."""
    cleaned = formatted.strip().upper().replace(" ", "").replace("\n", "")
    if not cleaned.startswith(_MRK_PREFIX + "-"):
        raise RecoveryError("Recovery key prefix mismatch.")
    body = cleaned[len(_MRK_PREFIX) + 1 :].replace("-", "")
    if len(body) != 56:
        raise RecoveryError("Recovery key length is invalid.")
    try:
        decoded = base64.b32decode(body, casefold=False)
    except Exception as exc:
        raise RecoveryError("Recovery key contains invalid Base32 characters.") from exc
    if len(decoded) != 35:
        raise RecoveryError("Recovery key decoded payload length invalid.")
    raw_key, embedded_chk = decoded[:32], decoded[32:]
    expected_chk = hashlib.sha256(raw_key).digest()[:3]
    if not hmac.compare_digest(embedded_chk, expected_chk):
        raise RecoveryError("Recovery key checksum verification failed (typo or corruption).")
    return bytearray(raw_key)


@dataclass(frozen=True)
class OnboardingCeremonyState:
    initialized: bool
    verified_complete: bool
    check_indices: tuple[int, ...]


class RecoveryCeremonyManager:
    """Manages one-time MRK onboarding display, offline acknowledgment, dry-run verify, and recovery."""

    def __init__(
        self,
        *,
        key_manager: KeyHierarchyManager,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._keys = key_manager
        self._redactor = redactor
        self._check_indices: tuple[int, ...] = (2, 7, 13)
        self._verified_complete: bool = key_manager.is_initialized

    @property
    def is_onboarding_complete(self) -> bool:
        return self._keys.is_initialized and self._verified_complete

    def begin_onboarding(self) -> dict[str, object]:
        """Generate MRK once for one-time UI display without persisting MRK anywhere."""
        if self._keys.is_initialized:
            raise RecoveryError("Key hierarchy already initialized; cannot regenerate initial MRK.")
        mrk = bytearray(secrets.token_bytes(32))
        try:
            formatted = format_recovery_key(mrk)
            if self._redactor is not None:
                self._redactor.register_secret(formatted)
                self._redactor.register_secret(bytes(mrk).hex())
            self._keys.initialize_with_recovery_key(mrk)
            self._verified_complete = False
            groups = formatted.split("-")
            return {
                "recovery_key_one_time": formatted,
                "check_group_indices": list(self._check_indices),
                "total_groups": len(groups) - 1,
                "storage_prohibition_notice": (
                    "Save this Offline Master Recovery Key in physical/personal offline storage. "
                    "A-Rei does NOT store or upload it and will never display it again."
                ),
            }
        finally:
            zero_bytearray(mrk)

    def complete_onboarding(
        self,
        *,
        reentered_recovery_key: str,
        offline_acknowledged: bool,
    ) -> OnboardingCeremonyState:
        """Require explicit offline handling ack + live dry-run KEK_recovery -> ORK unwrap."""
        if not self._keys.is_initialized:
            raise RecoveryError("Onboarding has not been initialized.")
        if not offline_acknowledged:
            raise RecoveryError("Owner must explicitly acknowledge offline recovery key handling.")

        mrk = parse_recovery_key(reentered_recovery_key)
        try:
            ok = self._keys.dry_run_unwrap_with_recovery_key(mrk)
            if not ok:
                raise RecoveryError("Recovery key dry-run unwrap check failed.")
            self._verified_complete = True
            return OnboardingCeremonyState(
                initialized=True,
                verified_complete=True,
                check_indices=self._check_indices,
            )
        finally:
            zero_bytearray(mrk)

    def execute_recovery(
        self,
        *,
        recovery_key: str,
        step_up_verified: bool = True,
        sessions: SessionRegistry | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> int:
        """Verify formatted MRK, unwrap ORK, re-wrap DPAPI, revoke sessions, and audit recovery."""
        if not step_up_verified:
            raise RecoveryError("Executing owner recovery requires Tier 3 step-up verification.")
        mrk = parse_recovery_key(recovery_key)
        revoked_count = 0
        try:
            self._keys.recover_with_mrk(mrk)
            self._verified_complete = True
            if sessions is not None:
                revoked_count = sessions.revoke_all(reason="owner_recovery_executed")
            if audit_logger is not None:
                audit_logger.verify_chain()
                audit_logger.append_event(
                    actor_type="owner",
                    actor_id="owner",
                    action_type="security.owner_recovery_executed",
                    target_summary="OWNER_RECOVERY_EXECUTED: ORK unwrapped and sessions revoked",
                    risk_tier=RiskTier.R4.label,
                    autonomy_level=int(AutonomyLevel.L3),
                    auth_tier_used=AuthTier.TIER_3.value,
                    policy_decision="ALLOW_RECOVERY",
                    outcome_status="RECOVERY_COMPLETED",
                    metadata={"revoked_sessions": revoked_count},
                )
            return revoked_count
        finally:
            zero_bytearray(mrk)
