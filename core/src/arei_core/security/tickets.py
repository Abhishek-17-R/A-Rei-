"""Cryptographically signed single-use Execution Tickets minted only by the Central PEP."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .errors import InvalidTicketError
from .risk import AuthTier, AutonomyLevel, RiskTier


def _hash_target(target: str) -> str:
    return hashlib.sha256(target.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ExecutionTicket:
    """Short-lived, single-action authorization token consumed by trusted execution runners."""

    ticket_id: str
    nonce: str
    actor_type: str
    actor_id: str
    workspace_id: str
    action_type: str
    target_digest: str
    risk_tier: RiskTier
    autonomy_level: AutonomyLevel
    auth_tier_used: AuthTier
    issued_at: float
    expires_at: float
    incognito: bool
    signature_hex: str

    def signing_payload(self) -> bytes:
        canonical = (
            f"{self.ticket_id}|{self.nonce}|{self.actor_type}|{self.actor_id}|"
            f"{self.workspace_id}|{self.action_type}|{self.target_digest}|"
            f"{self.risk_tier.label}|{int(self.autonomy_level)}|{self.auth_tier_used.value}|"
            f"{self.issued_at:.6f}|{self.expires_at:.6f}|{int(self.incognito)}"
        )
        return canonical.encode("utf-8")


class TicketAuthority:
    """Mints and validates single-use HMAC-SHA256 ExecutionTickets."""

    def __init__(
        self,
        *,
        is_halted_fn: Callable[[], bool] | None = None,
        now_fn: Callable[[], float] | None = None,
        default_ttl_s: float = 60.0,
    ) -> None:
        self._hmac_key = bytearray(secrets.token_bytes(32))
        self._is_halted_fn = is_halted_fn or (lambda: False)
        self._now_fn = now_fn or time.time
        self._default_ttl_s = default_ttl_s
        self._lock = threading.Lock()
        self._spent_nonces: dict[str, float] = {}

    def _sign(self, payload: bytes) -> str:
        return hmac.new(bytes(self._hmac_key), payload, hashlib.sha256).hexdigest()

    def mint(
        self,
        *,
        actor_type: str,
        actor_id: str,
        workspace_id: str,
        action_type: str,
        target: str,
        risk_tier: RiskTier,
        autonomy_level: AutonomyLevel,
        auth_tier_used: AuthTier,
        incognito: bool = False,
        ttl_s: float | None = None,
    ) -> ExecutionTicket:
        now = self._now_fn()
        ticket_id = secrets.token_hex(16)
        nonce = secrets.token_hex(16)
        expires_at = now + (ttl_s if ttl_s is not None else self._default_ttl_s)
        unsigned = ExecutionTicket(
            ticket_id=ticket_id,
            nonce=nonce,
            actor_type=actor_type,
            actor_id=actor_id,
            workspace_id=workspace_id,
            action_type=action_type,
            target_digest=_hash_target(target),
            risk_tier=risk_tier,
            autonomy_level=autonomy_level,
            auth_tier_used=auth_tier_used,
            issued_at=now,
            expires_at=expires_at,
            incognito=incognito,
            signature_hex="",
        )
        sig = self._sign(unsigned.signing_payload())
        return ExecutionTicket(
            ticket_id=unsigned.ticket_id,
            nonce=unsigned.nonce,
            actor_type=unsigned.actor_type,
            actor_id=unsigned.actor_id,
            workspace_id=unsigned.workspace_id,
            action_type=unsigned.action_type,
            target_digest=unsigned.target_digest,
            risk_tier=unsigned.risk_tier,
            autonomy_level=unsigned.autonomy_level,
            auth_tier_used=unsigned.auth_tier_used,
            issued_at=unsigned.issued_at,
            expires_at=unsigned.expires_at,
            incognito=unsigned.incognito,
            signature_hex=sig,
        )

    def verify_and_consume(
        self,
        ticket: ExecutionTicket,
        *,
        actor_id: str,
        action_type: str,
        target: str = "",
        workspace_id: str | None = None,
    ) -> None:
        """Validate HMAC, E-Stop state, expiry, scope, and single-use nonce consumption."""
        if self._is_halted_fn():
            raise InvalidTicketError("Core is halted; execution tickets cannot be consumed.")

        expected_sig = self._sign(ticket.signing_payload())
        if not hmac.compare_digest(expected_sig, ticket.signature_hex):
            raise InvalidTicketError("ExecutionTicket signature verification failed.")

        now = self._now_fn()
        if now > ticket.expires_at:
            raise InvalidTicketError("ExecutionTicket has expired.")
        if ticket.actor_id != actor_id or ticket.action_type != action_type:
            raise InvalidTicketError("ExecutionTicket actor or action_type mismatch.")
        if workspace_id is not None and ticket.workspace_id != workspace_id:
            raise InvalidTicketError("ExecutionTicket workspace mismatch.")
        if ticket.target_digest != _hash_target(target):
            raise InvalidTicketError("ExecutionTicket target digest mismatch.")

        with self._lock:
            # Prune expired spent nonces cleanly
            expired = [k for k, exp in self._spent_nonces.items() if exp < now]
            for k in expired:
                self._spent_nonces.pop(k, None)
            if ticket.nonce in self._spent_nonces:
                raise InvalidTicketError("ExecutionTicket nonce already consumed (replay blocked).")
            self._spent_nonces[ticket.nonce] = ticket.expires_at
