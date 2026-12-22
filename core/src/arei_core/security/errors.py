"""Typed security, policy, audit, and recovery exceptions for M1.2."""
from __future__ import annotations


class SecurityPolicyError(Exception):
    """Base exception for deterministic A-Rei security and policy failures."""


class EmergencyHaltedError(SecurityPolicyError):
    """Raised when Core is in EMERGENCY_HALTED state and rejects execution."""


class PolicyDeniedError(SecurityPolicyError):
    """Raised when PEP denies an action under D-01/D-03/D-04 rules."""


class AuthorizationRequiredError(SecurityPolicyError):
    """Raised when an action passes policy eligibility but needs Tier 2 or Tier 3 approval."""

    def __init__(
        self,
        message: str,
        *,
        required_auth_tier: str,
        risk_tier: str,
        challenge_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.required_auth_tier = required_auth_tier
        self.risk_tier = risk_tier
        self.challenge_id = challenge_id


class InvalidTicketError(SecurityPolicyError):
    """Raised when an ExecutionTicket is missing, forged, expired, replayed, or mismatched."""


class AuditIntegrityError(SecurityPolicyError):
    """Raised when hash-chain reconstruction or external checkpoint verification fails."""


class KeyHierarchyError(SecurityPolicyError):
    """Raised on ORK/DEK wrapping, unwrapping, or vault storage failures."""


class RecoveryError(KeyHierarchyError):
    """Raised when Offline Master Recovery Key validation, onboarding, or unwrap fails."""
