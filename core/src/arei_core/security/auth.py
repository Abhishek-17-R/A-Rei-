"""Tier 1-3 authentication, Core-wide session revocation registry, and UI confirmations."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from arei_core.windows_bridge import (
    HelloStatus,
    VerificationOutcome,
    get_owner_sid_string,
    request_step_up_auth,
)

from .errors import PolicyDeniedError
from .risk import AuthTier, RiskTier


@dataclass
class CoreSessionRecord:
    session_id: str
    owner_sid: str
    issued_at: float
    expires_at: float
    last_active_at: float
    idle_timeout_s: float
    revoked: bool = False
    revocation_reason: str | None = None


class SessionRegistry:
    """Core-wide Tier 1 session & revocation registry shared across PEP, IPC, Recovery, and E-Stop."""

    def __init__(
        self,
        *,
        now_fn: Callable[[], float] | None = None,
        default_ttl_s: float = 3600.0,
        default_idle_s: float = 900.0,
    ) -> None:
        self._now_fn = now_fn or time.time
        self._default_ttl_s = default_ttl_s
        self._default_idle_s = default_idle_s
        self._lock = threading.Lock()
        self._sessions: dict[str, CoreSessionRecord] = {}
        self._revoked_ids: set[str] = set()

    def create_session(
        self,
        *,
        session_id: str | None = None,
        owner_sid: str | None = None,
        ttl_s: float | None = None,
        idle_timeout_s: float | None = None,
    ) -> CoreSessionRecord:
        now = self._now_fn()
        sid = session_id or secrets.token_hex(16)
        rec = CoreSessionRecord(
            session_id=sid,
            owner_sid=owner_sid or get_owner_sid_string(),
            issued_at=now,
            expires_at=now + (ttl_s if ttl_s is not None else self._default_ttl_s),
            last_active_at=now,
            idle_timeout_s=idle_timeout_s if idle_timeout_s is not None else self._default_idle_s,
        )
        with self._lock:
            self._sessions[sid] = rec
            self._revoked_ids.discard(sid)
        return rec

    def validate_session(self, session_id: str) -> CoreSessionRecord:
        now = self._now_fn()
        with self._lock:
            if session_id in self._revoked_ids:
                raise PolicyDeniedError("Tier 1 session has been revoked.")
            rec = self._sessions.get(session_id)
            if rec is None or rec.revoked:
                raise PolicyDeniedError("Tier 1 session is missing or revoked.")
            if now > rec.expires_at or (now - rec.last_active_at) > rec.idle_timeout_s:
                rec.revoked = True
                self._revoked_ids.add(session_id)
                raise PolicyDeniedError("Tier 1 session expired or idle-locked.")
            rec.last_active_at = now
            return rec

    def is_revoked(self, session_id: str) -> bool:
        with self._lock:
            rec = self._sessions.get(session_id)
            return session_id in self._revoked_ids or (rec is not None and rec.revoked)

    def revoke_session(self, session_id: str, reason: str = "owner_revoked") -> None:
        with self._lock:
            self._revoked_ids.add(session_id)
            rec = self._sessions.get(session_id)
            if rec is not None:
                rec.revoked = True
                rec.revocation_reason = reason

    def revoke_all(self, reason: str = "security_revocation") -> int:
        with self._lock:
            count = 0
            for sid, rec in self._sessions.items():
                if not rec.revoked:
                    rec.revoked = True
                    rec.revocation_reason = reason
                    count += 1
                self._revoked_ids.add(sid)
            return count


@dataclass
class ConfirmationChallenge:
    challenge_id: str
    action_digest: str
    actor_id: str
    action_type: str
    target_summary: str
    risk_tier: RiskTier
    required_auth_tier: AuthTier
    consequences: str
    created_at: float
    expires_at: float
    approved: bool = False
    denied: bool = False
    consumed: bool = False
    step_up_verified: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


class ConfirmationManager:
    """Native Tier 2/3 Confirmation Modal state store (cannot be approved via LLM text)."""

    def __init__(self, *, now_fn: Callable[[], float] | None = None, ttl_s: float = 180.0) -> None:
        self._now_fn = now_fn or time.time
        self._ttl_s = ttl_s
        self._lock = threading.Lock()
        self._challenges: dict[str, ConfirmationChallenge] = {}

    @staticmethod
    def compute_action_digest(actor_id: str, action_type: str, target: str, risk_tier: RiskTier) -> str:
        raw = f"{actor_id}|{action_type}|{target}|{risk_tier.label}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def create_or_reuse_pending(
        self,
        *,
        actor_id: str,
        action_type: str,
        target: str,
        target_summary: str,
        risk_tier: RiskTier,
        required_auth_tier: AuthTier,
        consequences: str,
    ) -> ConfirmationChallenge:
        now = self._now_fn()
        digest = self.compute_action_digest(actor_id, action_type, target, risk_tier)
        with self._lock:
            challenge = ConfirmationChallenge(
                challenge_id=f"chg_{secrets.token_hex(12)}",
                action_digest=digest,
                actor_id=actor_id,
                action_type=action_type,
                target_summary=target_summary,
                risk_tier=risk_tier,
                required_auth_tier=required_auth_tier,
                consequences=consequences,
                created_at=now,
                expires_at=now + self._ttl_s,
            )
            self._challenges[challenge.challenge_id] = challenge
            return challenge

    def submit_trusted_ui_decision(
        self,
        challenge_id: str,
        *,
        approve: bool,
        from_trusted_ui: bool,
        step_up_verified: bool = False,
    ) -> ConfirmationChallenge:
        if not from_trusted_ui:
            raise PolicyDeniedError("Confirmations may only come from the trusted native UI surface.")
        now = self._now_fn()
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if ch is None:
                raise PolicyDeniedError("Confirmation challenge not found.")
            if now > ch.expires_at:
                raise PolicyDeniedError("Confirmation challenge expired.")
            if ch.consumed:
                raise PolicyDeniedError("Confirmation challenge already consumed.")
            if approve:
                if ch.required_auth_tier == AuthTier.TIER_3 and not step_up_verified:
                    raise PolicyDeniedError("Tier 3 action requires fresh step-up verification.")
                ch.approved = True
                ch.step_up_verified = step_up_verified
            else:
                ch.denied = True
            return ch

    def consume_if_approved(
        self,
        challenge_id: str,
        *,
        actor_id: str,
        action_type: str,
        target: str,
        risk_tier: RiskTier,
    ) -> AuthTier:
        now = self._now_fn()
        expected_digest = self.compute_action_digest(actor_id, action_type, target, risk_tier)
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if ch is None or now > ch.expires_at or ch.consumed or ch.denied or not ch.approved:
                raise PolicyDeniedError("Valid approved confirmation challenge missing.")
            if ch.action_digest != expected_digest:
                raise PolicyDeniedError("Confirmation challenge does not match requested action/target.")
            if ch.required_auth_tier == AuthTier.TIER_3 and not ch.step_up_verified:
                raise PolicyDeniedError("Tier 3 confirmation missing verified fresh step-up.")
            ch.consumed = True
            return ch.required_auth_tier

    def list_pending(self) -> list[ConfirmationChallenge]:
        now = self._now_fn()
        with self._lock:
            return [
                ch
                for ch in self._challenges.values()
                if not ch.consumed and not ch.denied and not ch.approved and now <= ch.expires_at
            ]


class StepUpAuthenticator:
    """Zero-cache Tier 3 verification wrapper around M1.1 Windows Hello / CredUI."""

    def __init__(
        self,
        verifier_fn: Callable[[str], Awaitable[tuple[VerificationOutcome, HelloStatus | None]]] | None = None,
    ) -> None:
        self._verifier_fn = verifier_fn or self._default_verifier

    @staticmethod
    async def _default_verifier(reason: str) -> tuple[VerificationOutcome, HelloStatus | None]:
        return await request_step_up_auth(reason)

    async def verify_fresh(self, reason: str) -> tuple[bool, VerificationOutcome]:
        outcome, _status = await self._verifier_fn(reason)
        ok = outcome in (VerificationOutcome.VERIFIED_HELLO, VerificationOutcome.VERIFIED_OS_FALLBACK)
        return ok, outcome
