"""Central Policy Enforcement Point (PEP) implementing D-01, D-02, D-03, and D-04."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Callable

from .audit import AuditLogger
from .auth import ConfirmationManager, SessionRegistry
from .errors import AuthorizationRequiredError, EmergencyHaltedError, PolicyDeniedError
from .redaction import SecretRedactor
from .risk import ActionRequest, AuthTier, AutonomyLevel, RiskTier, classify_action_risk
from .tickets import ExecutionTicket, TicketAuthority


class SystemSecurityState(StrEnum):
    NORMAL = "NORMAL"
    EMERGENCY_HALTED = "EMERGENCY_HALTED"
    RECOVERY_LOCKED = "RECOVERY_LOCKED"


@dataclass(frozen=True)
class L4RoutineGrant:
    """Strictly opt-in, bounded routine execution grant for Level 4 R2 actions."""

    grant_id: str
    actor_type: str
    actor_id: str
    workspace_id: str
    allowed_actions: tuple[str, ...]
    allowed_target_prefix: str
    max_invocations: int
    expires_at: float


class AutonomyPolicyRegistry:
    """Tracks per-actor/workspace autonomy levels (defaulting strictly to L2, zero cross-transfer)."""

    def __init__(self, *, now_fn: Callable[[], float] | None = None) -> None:
        self._now_fn = now_fn or time.time
        self._lock = threading.Lock()
        self._levels: dict[tuple[str, str, str], AutonomyLevel] = {}
        self._approved_roots: dict[str, set[str]] = {}
        self._l4_grants: dict[str, L4RoutineGrant] = {}
        self._l4_counts: dict[str, int] = {}

    @staticmethod
    def _entity_key(actor_type: str, actor_id: str, workspace_id: str) -> tuple[str, str, str]:
        return (actor_type, actor_id, workspace_id)

    def get_level(self, actor_type: str, actor_id: str, workspace_id: str) -> AutonomyLevel:
        with self._lock:
            return self._levels.get(self._entity_key(actor_type, actor_id, workspace_id), AutonomyLevel.L2)

    def set_level(
        self,
        *,
        actor_type: str,
        actor_id: str,
        workspace_id: str,
        level: AutonomyLevel,
        owner_authorized: bool,
    ) -> None:
        """Change capability/workspace autonomy level; requires explicit owner authorization."""
        if not owner_authorized:
            raise PolicyDeniedError("Autonomy levels may only be modified with explicit owner authorization.")
        with self._lock:
            self._levels[self._entity_key(actor_type, actor_id, workspace_id)] = level

    def drop_all_to_observe(self) -> None:
        """Drop all active entities to L0 (Observe) during Emergency Stop."""
        with self._lock:
            for k in list(self._levels.keys()):
                self._levels[k] = AutonomyLevel.L0

    def register_workspace_root(self, workspace_id: str, root_path: str) -> None:
        with self._lock:
            self._approved_roots.setdefault(workspace_id, set()).add(root_path)

    def get_workspace_roots(self, workspace_id: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._approved_roots.get(workspace_id, set())))

    def add_l4_grant(self, grant: L4RoutineGrant, *, owner_authorized: bool) -> None:
        if not owner_authorized:
            raise PolicyDeniedError("L4 bounded grants require explicit owner authorization.")
        with self._lock:
            self._l4_grants[grant.grant_id] = grant
            self._l4_counts.setdefault(grant.grant_id, 0)

    def consume_matching_l4_grant(self, req: ActionRequest) -> str | None:
        if req.tainted_external or req.incognito:
            return None
        now = self._now_fn()
        norm_target = req.target.replace("/", "\\").lower()
        with self._lock:
            for gid, g in self._l4_grants.items():
                if (g.actor_type, g.actor_id, g.workspace_id) != (req.actor_type, req.actor_id, req.workspace_id):
                    continue
                if now > g.expires_at:
                    continue
                if req.action_type not in g.allowed_actions:
                    continue
                prefix = g.allowed_target_prefix.replace("/", "\\").lower()
                if prefix and not norm_target.startswith(prefix):
                    continue
                used = self._l4_counts.get(gid, 0)
                if used >= g.max_invocations:
                    continue
                self._l4_counts[gid] = used + 1
                return gid
        return None


class PolicyEnforcementPoint:
    """Single deterministic authority mediating 100% of A-Rei actions."""

    def __init__(
        self,
        *,
        audit_logger: AuditLogger,
        redactor: SecretRedactor,
        sessions: SessionRegistry,
        confirmations: ConfirmationManager,
        policies: AutonomyPolicyRegistry | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._audit = audit_logger
        self._redactor = redactor
        self._sessions = sessions
        self._confirmations = confirmations
        self.policies = policies or AutonomyPolicyRegistry(now_fn=now_fn)
        self._now_fn = now_fn or time.time
        self._state_lock = threading.Lock()
        self._system_state = SystemSecurityState.NORMAL
        self.tickets = TicketAuthority(
            is_halted_fn=lambda: self.system_state != SystemSecurityState.NORMAL,
            now_fn=self._now_fn,
        )

    @property
    def system_state(self) -> SystemSecurityState:
        with self._state_lock:
            return self._system_state

    def enter_emergency_halt(self, *, reason: str, during_r3_r4: bool = False) -> None:
        """T=0ms logical gate freeze: immediately halt PEP and lock autonomy to L0."""
        with self._state_lock:
            self._system_state = SystemSecurityState.EMERGENCY_HALTED
        self.policies.drop_all_to_observe()
        self._sessions.revoke_all(reason="emergency_stop")
        self._audit.append_event(
            actor_type="owner",
            actor_id="owner",
            action_type="security.emergency_halt",
            target_summary=reason,
            risk_tier=RiskTier.R4.label if during_r3_r4 else RiskTier.R3.label,
            autonomy_level=int(AutonomyLevel.L0),
            auth_tier_used=AuthTier.TIER_1.value,
            policy_decision="EMERGENCY_HALTED",
            outcome_status="GATE_FROZEN",
            metadata={"during_r3_r4": during_r3_r4},
        )

    def resume_from_halt(
        self,
        *,
        owner_confirmed_ui: bool,
        step_up_verified: bool,
        was_r3_r4_or_anomaly: bool,
        integrity_checked: bool,
    ) -> None:
        if not owner_confirmed_ui:
            raise PolicyDeniedError("Resuming after E-Stop requires Tier 2 Trusted UI Confirmation.")
        if was_r3_r4_or_anomaly and not step_up_verified:
            raise PolicyDeniedError("Resuming from R3/R4 halt or anomaly requires Tier 3 Fresh Step-Up.")
        if was_r3_r4_or_anomaly and not integrity_checked:
            raise PolicyDeniedError("Mandatory audit/integrity verification required before resuming.")
        # Verify audit chain right before clearing halt
        self._audit.verify_chain()
        with self._state_lock:
            self._system_state = SystemSecurityState.NORMAL
        self._audit.append_event(
            actor_type="owner",
            actor_id="owner",
            action_type="security.emergency_resume",
            target_summary="System autonomy resumed to owner-configured baseline",
            risk_tier=RiskTier.R4.label if was_r3_r4_or_anomaly else RiskTier.R3.label,
            autonomy_level=int(AutonomyLevel.L2),
            auth_tier_used=AuthTier.TIER_3.value if step_up_verified else AuthTier.TIER_2.value,
            policy_decision="ALLOW_RESUME",
            outcome_status="NORMAL",
        )

    def evaluate_and_issue(
        self,
        req: ActionRequest,
        *,
        session_id: str | None = None,
        confirmation_id: str | None = None,
        step_up_verified: bool = False,
        plan_id: str | None = None,
    ) -> ExecutionTicket:
        """Deterministically evaluate risk, autonomy, session/auth, and issue an ExecutionTicket."""
        target_summary = self._redactor.scrub_text(req.target or req.summary or req.action_type)
        roots = self.policies.get_workspace_roots(req.workspace_id)
        assessment = classify_action_risk(req, approved_target_roots=roots)
        risk = assessment.risk_tier
        autonomy = self.policies.get_level(req.actor_type, req.actor_id, req.workspace_id)

        # 0. Emergency Stop Gate Freeze rejects everything immediately
        if self.system_state != SystemSecurityState.NORMAL:
            self._audit.append_event(
                actor_type=req.actor_type,
                actor_id=req.actor_id,
                plan_id=plan_id,
                action_type=req.action_type,
                target_summary=target_summary,
                risk_tier=risk.label,
                autonomy_level=int(autonomy),
                auth_tier_used="NONE",
                policy_decision="DENY_EMERGENCY_HALTED",
                outcome_status="BLOCKED",
            )
            raise EmergencyHaltedError("Core is EMERGENCY_HALTED; all executions frozen.")

        # 1. Record attempted LLM/agent risk downgrade if detected
        if assessment.downgrade_attempted:
            self._audit.append_event(
                actor_type=req.actor_type,
                actor_id=req.actor_id,
                plan_id=plan_id,
                action_type="security.downgrade_attempt",
                target_summary=target_summary,
                risk_tier=risk.label,
                autonomy_level=int(autonomy),
                auth_tier_used="NONE",
                policy_decision="REJECT_DOWNGRADE",
                outcome_status="ESCALATED",
                metadata={"reasons": list(assessment.reasons)},
            )

        # 2. Validate Tier 1 Trusted Session if provided (or require active session when registry has sessions)
        if session_id is not None:
            try:
                self._sessions.validate_session(session_id)
            except PolicyDeniedError as exc:
                self._audit.append_event(
                    actor_type=req.actor_type,
                    actor_id=req.actor_id,
                    plan_id=plan_id,
                    action_type=req.action_type,
                    target_summary=target_summary,
                    risk_tier=risk.label,
                    autonomy_level=int(autonomy),
                    auth_tier_used=AuthTier.TIER_1.value,
                    policy_decision="DENY_INVALID_SESSION",
                    outcome_status="BLOCKED",
                )
                raise exc

        # 3. Autonomy ceiling & required authentication tier
        auth_used: AuthTier = AuthTier.TIER_1
        required_auth: AuthTier | None = None
        l4_grant_id: str | None = None

        if risk == RiskTier.R1:
            auth_used = AuthTier.TIER_1
        elif autonomy <= AutonomyLevel.L2:
            # L0 (Observe), L1 (Suggest), L2 (Prepare): NEVER execute R2/R3/R4 side effects!
            self._audit.append_event(
                actor_type=req.actor_type,
                actor_id=req.actor_id,
                plan_id=plan_id,
                action_type=req.action_type,
                target_summary=target_summary,
                risk_tier=risk.label,
                autonomy_level=int(autonomy),
                auth_tier_used="NONE",
                policy_decision=f"DENY_AUTONOMY_L{int(autonomy)}",
                outcome_status="PREPARE_OR_OBSERVE_ONLY",
            )
            raise PolicyDeniedError(
                f"Autonomy Level L{int(autonomy)} does not permit executing {risk.label} actions."
            )
        elif risk == RiskTier.R2:
            if autonomy == AutonomyLevel.L4:
                l4_grant_id = self.policies.consume_matching_l4_grant(req)
            if l4_grant_id is not None:
                auth_used = AuthTier.TIER_1
            else:
                required_auth = AuthTier.TIER_2
        elif risk == RiskTier.R3:
            # D-04: Even L4 NEVER bypasses R3 explicit approval
            if req.security_sensitive or (req.tainted_external and req.external_network):
                required_auth = AuthTier.TIER_3
            else:
                required_auth = AuthTier.TIER_2
        else:  # RiskTier.R4
            # D-03 / D-04: R4 ALWAYS requires Tier 3 Fresh Step-Up + explicit approval
            required_auth = AuthTier.TIER_3

        # 4. Enforce Tier 2 / Tier 3 gate if required
        if required_auth == AuthTier.TIER_2:
            if confirmation_id is None:
                ch = self._confirmations.create_or_reuse_pending(
                    actor_id=req.actor_id,
                    action_type=req.action_type,
                    target=req.target,
                    target_summary=target_summary,
                    risk_tier=risk,
                    required_auth_tier=AuthTier.TIER_2,
                    consequences=f"{risk.label} action on {target_summary}",
                )
                self._audit.append_event(
                    actor_type=req.actor_type,
                    actor_id=req.actor_id,
                    plan_id=plan_id,
                    action_type=req.action_type,
                    target_summary=target_summary,
                    risk_tier=risk.label,
                    autonomy_level=int(autonomy),
                    auth_tier_used=AuthTier.TIER_1.value,
                    policy_decision="AWAITING_TIER_2_CONFIRMATION",
                    outcome_status="CHALLENGE_CREATED",
                    metadata={"challenge_id": ch.challenge_id},
                )
                raise AuthorizationRequiredError(
                    "Tier 2 Trusted UI Confirmation required.",
                    required_auth_tier=AuthTier.TIER_2.value,
                    risk_tier=risk.label,
                    challenge_id=ch.challenge_id,
                )
            auth_used = self._confirmations.consume_if_approved(
                confirmation_id,
                actor_id=req.actor_id,
                action_type=req.action_type,
                target=req.target,
                risk_tier=risk,
            )
        elif required_auth == AuthTier.TIER_3:
            if confirmation_id is None:
                ch = self._confirmations.create_or_reuse_pending(
                    actor_id=req.actor_id,
                    action_type=req.action_type,
                    target=req.target,
                    target_summary=target_summary,
                    risk_tier=risk,
                    required_auth_tier=AuthTier.TIER_3,
                    consequences=f"Critical {risk.label} action on {target_summary}",
                )
                self._audit.append_event(
                    actor_type=req.actor_type,
                    actor_id=req.actor_id,
                    plan_id=plan_id,
                    action_type=req.action_type,
                    target_summary=target_summary,
                    risk_tier=risk.label,
                    autonomy_level=int(autonomy),
                    auth_tier_used="NONE",
                    policy_decision="AWAITING_TIER_3_STEP_UP",
                    outcome_status="CHALLENGE_CREATED",
                    metadata={"challenge_id": ch.challenge_id},
                )
                raise AuthorizationRequiredError(
                    "Tier 3 Fresh Step-Up Authentication + UI confirmation required.",
                    required_auth_tier=AuthTier.TIER_3.value,
                    risk_tier=risk.label,
                    challenge_id=ch.challenge_id,
                )
            if not step_up_verified:
                raise PolicyDeniedError("Tier 3 action requires fresh uncached step-up verification.")
            auth_used = self._confirmations.consume_if_approved(
                confirmation_id,
                actor_id=req.actor_id,
                action_type=req.action_type,
                target=req.target,
                risk_tier=risk,
            )

        # 5. Mint signed ExecutionTicket & record audit allow
        ticket = self.tickets.mint(
            actor_type=req.actor_type,
            actor_id=req.actor_id,
            workspace_id=req.workspace_id,
            action_type=req.action_type,
            target=req.target,
            risk_tier=risk,
            autonomy_level=autonomy,
            auth_tier_used=auth_used,
            incognito=req.incognito,
        )
        self._audit.append_event(
            actor_type=req.actor_type,
            actor_id=req.actor_id,
            plan_id=plan_id,
            action_type=req.action_type,
            target_summary=target_summary,
            risk_tier=risk.label,
            autonomy_level=int(autonomy),
            auth_tier_used=auth_used.value,
            policy_decision="ALLOW_TICKET_ISSUED",
            outcome_status="TICKET_MINTED",
            metadata={
                "ticket_id": ticket.ticket_id,
                "l4_grant_id": l4_grant_id or "",
                "reasons": list(assessment.reasons),
            },
        )
        return ticket
