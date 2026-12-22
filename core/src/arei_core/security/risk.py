"""Deterministic R1-R4 action risk classification and D-03/D-04 autonomy types."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Iterable


class RiskTier(IntEnum):
    """D-03 ordered action risk tiers (higher integer = higher risk)."""

    R1 = 1
    R2 = 2
    R3 = 3
    R4 = 4

    @property
    def label(self) -> str:
        return f"R{int(self)}"


class AutonomyLevel(IntEnum):
    """D-04 graduated autonomy model."""

    L0 = 0  # Observe
    L1 = 1  # Suggest
    L2 = 2  # Prepare (mandatory launch default)
    L3 = 3  # Approved Execution
    L4 = 4  # Bounded Autonomy (opt-in per routine only; never bypasses R3/R4)


class AuthTier(StrEnum):
    """D-02 authentication gate tiers."""

    TIER_1 = "TIER_1"
    TIER_2 = "TIER_2"
    TIER_3 = "TIER_3"


@dataclass(frozen=True)
class ActionRequest:
    """Canonical context-rich action descriptor evaluated by the Central PEP."""

    actor_type: str  # "owner" | "core" | "agent" | "plugin" | "device"
    actor_id: str
    action_type: str
    workspace_id: str = "default"
    target: str = ""
    summary: str = ""
    reversible: bool = True
    external_network: bool = False
    tainted_external: bool = False
    incognito: bool = False
    security_sensitive: bool = False
    financial: bool = False
    destructive: bool = False
    bulk_count: int = 1
    uncertainty: bool = False
    proposed_risk: RiskTier | None = None
    proposed_auth_tier: AuthTier | None = None


@dataclass(frozen=True)
class RiskAssessment:
    """Result of deterministic PEP risk classification."""

    risk_tier: RiskTier
    reasons: tuple[str, ...]
    downgrade_attempted: bool
    proposed_risk: RiskTier | None


_SENSITIVE_TARGET_RE = re.compile(
    r"(?i)(\\.env(?:\.|$)|[/\\]\.ssh[/\\]|win32cred|credential|c:\\windows|c:/windows|"
    r"\\system32|/system32|hklm\\|audit\.db|keys_manifest|recovery_wrapped_ork|"
    r"\\appdata\\.*cookies|master[-_]?recovery)",
)

_R4_ACTION_PREFIXES = (
    "security.",
    "policy.",
    "auth.",
    "recovery.",
    "financial.",
    "payment.",
    "admin.",
    "privilege.",
    "wipe.",
)

_R3_ACTION_PREFIXES = (
    "external.",
    "email.",
    "message.",
    "publish.",
    "software.install",
    "plugin.install",
    "plugin.enable",
    "system.setting",
    "file.delete",
    "chat.cloud",
)

_R2_ACTION_PREFIXES = (
    "file.write",
    "file.create",
    "file.move",
    "workspace.organize",
    "code.modify",
    "config.preference",
)

_R1_ACTIONS = frozenset(
    {
        "chat.local",
        "file.read",
        "search.local",
        "status.read",
        "model.status",
        "session.read",
        "audit.read",
    }
)


def _normalize_path(path: str) -> str:
    return path.replace("/", "\\").strip().lower()


def _target_in_approved_workspaces(target: str, approved_roots: Iterable[str]) -> bool:
    if not target:
        return True
    norm_target = _normalize_path(target)
    for root in approved_roots:
        norm_root = _normalize_path(root).rstrip("\\")
        if norm_root and (norm_target == norm_root or norm_target.startswith(norm_root + "\\")):
            return True
    return False


def classify_action_risk(
    req: ActionRequest,
    approved_target_roots: Iterable[str] = (),
) -> RiskAssessment:
    """Deterministically classify action risk based on context, impact, and uncertainty.

    Invariants:
    - Never uses LLM output to lower risk.
    - Escalates upward on uncertainty, tainted external context, bulk scope, or sensitive targets.
    - Records downgrade_attempted=True if proposed_risk < deterministic floor.
    """
    reasons: list[str] = []
    tier = RiskTier.R1
    action = req.action_type.strip().lower()
    target = req.target.strip()
    approved_list = tuple(approved_target_roots)

    # 1. Unconditional R4 triggers
    if req.financial or any(action.startswith(p) for p in ("financial.", "payment.")):
        tier = RiskTier.R4
        reasons.append("financial_action")
    if req.security_sensitive or any(action.startswith(p) for p in _R4_ACTION_PREFIXES):
        tier = RiskTier.R4
        reasons.append("security_or_policy_critical")
    if target and _SENSITIVE_TARGET_RE.search(target):
        tier = RiskTier.R4
        reasons.append("sensitive_system_or_credential_target")
    if req.destructive and not req.reversible:
        tier = RiskTier.R4
        reasons.append("irreversible_destructive_action")

    # 2. Action-baseline classification (if not already R4)
    if tier < RiskTier.R4:
        if action in _R1_ACTIONS:
            tier = max(tier, RiskTier.R1)
            reasons.append("read_or_local_inference_baseline")
        elif any(action.startswith(p) for p in _R2_ACTION_PREFIXES):
            tier = max(tier, RiskTier.R2)
            reasons.append("workspace_modification_baseline")
        elif any(action.startswith(p) for p in _R3_ACTION_PREFIXES):
            # Owner-initiated direct sanitized cloud chat stays R1 unless tainted/agent-driven/external-sensitive
            if (
                action == "chat.cloud"
                and req.actor_type in ("owner", "core")
                and not req.tainted_external
                and not req.uncertainty
            ):
                tier = max(tier, RiskTier.R1)
                reasons.append("owner_initiated_redacted_cloud_chat")
            else:
                tier = max(tier, RiskTier.R3)
                reasons.append("external_or_system_modifying_baseline")
        else:
            # Unknown action type fails upward under D-03 uncertainty rule
            tier = max(tier, RiskTier.R3)
            reasons.append("unknown_action_type_fail_upward")

    # 3. Context escalation triggers (D-03 / D-04)
    if req.external_network and tier < RiskTier.R3:
        if not (action == "chat.cloud" and req.actor_type in ("owner", "core") and not req.tainted_external):
            tier = RiskTier.R3
            reasons.append("external_network_escalation")

    if req.tainted_external:
        if req.external_network and tier < RiskTier.R3:
            tier = RiskTier.R3
            reasons.append("tainted_external_network_escalation")
        elif tier == RiskTier.R2:
            tier = RiskTier.R3
            reasons.append("tainted_external_mutation_escalation")

    if req.bulk_count > 10 and tier == RiskTier.R2:
        tier = RiskTier.R3
        reasons.append("bulk_operation_threshold_exceeded")

    if req.destructive and tier < RiskTier.R3:
        tier = RiskTier.R3
        reasons.append("destructive_flag_escalation")

    if not req.reversible and tier < RiskTier.R3:
        tier = RiskTier.R3
        reasons.append("irreversible_escalation")

    if target and action.startswith(("file.", "workspace.", "code.")) and approved_list:
        if not _target_in_approved_workspaces(target, approved_list) and tier < RiskTier.R3:
            tier = RiskTier.R3
            reasons.append("outside_approved_workspace_root")

    if req.uncertainty and tier < RiskTier.R3:
        tier = RiskTier.R3
        reasons.append("uncertainty_fail_upward")

    if req.actor_type in ("agent", "plugin") and tier == RiskTier.R2 and not approved_list:
        tier = RiskTier.R3
        reasons.append("unscoped_agent_or_plugin_mutation")

    # 4. Enforce immutable floor against advisory proposed_risk
    downgrade_attempted = False
    if req.proposed_risk is not None:
        if req.proposed_risk < tier:
            downgrade_attempted = True
            reasons.append(f"rejected_risk_downgrade_{req.proposed_risk.label}_to_{tier.label}")
        elif req.proposed_risk > tier:
            tier = req.proposed_risk
            reasons.append(f"advisory_escalated_to_{req.proposed_risk.label}")

    return RiskAssessment(
        risk_tier=tier,
        reasons=tuple(reasons),
        downgrade_attempted=downgrade_attempted,
        proposed_risk=req.proposed_risk,
    )
