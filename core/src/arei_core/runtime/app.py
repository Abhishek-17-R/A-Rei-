"""FastAPI application and CoreRuntime dependency wiring for areid."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from arei_core.models import (
    DEFAULT_MODEL_PROFILES,
    ChatMessage,
    GatewayRequest,
    GeminiAdapter,
    LlamaServerConfig,
    LlamaServerManager,
    ModelGateway,
    OpenAICompatibleAdapter,
    PrivacyMode,
    RamGovernor,
    RamGovernorConfig,
)
from arei_core.security import (
    ActionRequest,
    AuditIntegrityError,
    AuditLogger,
    AuthorizationRequiredError,
    AutonomyLevel,
    ConfirmationManager,
    KeyHierarchyManager,
    PolicyDeniedError,
    PolicyEnforcementPoint,
    RecoveryCeremonyManager,
    RecoveryError,
    SecretRedactor,
    SessionRegistry,
    StepUpAuthenticator,
)
from arei_core.windows_bridge import (
    CredentialVault,
    PipeSession,
    check_hello_status,
    probe_hotkey,
)

from .estop import EmergencyStopController
from .orchestrator import TaskOrchestrator


@dataclass
class CoreRuntimeConfig:
    data_dir: Path = Path.home() / "AppData" / "Local" / "A-Rei"
    vault_prefix: str = "A-Rei:"
    llama_cache_dir: Path = Path(r"C:\Projects\A-Rei\.phase0-cache\llama")
    llama_backend: str = "cpu"
    primary_hotkey: str = "Ctrl+Alt+F12"
    fallback_hotkey: str = "Ctrl+Alt+F11"


class CoreRuntime:
    """Integrated M1.1–M1.4 Core service graph."""

    def __init__(
        self,
        *,
        config: CoreRuntimeConfig | None = None,
        ram_governor: RamGovernor | None = None,
        step_up_auth: StepUpAuthenticator | None = None,
        gemini_adapter: GeminiAdapter | None = None,
        openai_adapter: OpenAICompatibleAdapter | None = None,
    ) -> None:
        self.config = config or CoreRuntimeConfig()
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.vault = CredentialVault(prefix=self.config.vault_prefix)
        self.redactor = SecretRedactor()
        self.keys = KeyHierarchyManager(data_dir=self.config.data_dir / "keys", vault=self.vault)
        self.recovery = RecoveryCeremonyManager(key_manager=self.keys, redactor=self.redactor)
        self.sessions = SessionRegistry()
        self.confirmations = ConfirmationManager()
        self.step_up = step_up_auth or StepUpAuthenticator()
        self.ram_governor = ram_governor or RamGovernor(config=RamGovernorConfig())
        self.local_runtime = LlamaServerManager(
            ram_governor=self.ram_governor,
            redactor=self.redactor,
            config=LlamaServerConfig(
                cache_root=self.config.llama_cache_dir,
                backend=self.config.llama_backend,
            ),
        )
        self.gemini = gemini_adapter or GeminiAdapter(vault=self.vault, redactor=self.redactor)
        self.openai_compat = openai_adapter or OpenAICompatibleAdapter(
            vault=self.vault, redactor=self.redactor
        )

        self.audit: AuditLogger | None = None
        self.pep: PolicyEnforcementPoint | None = None
        self.gateway: ModelGateway | None = None
        self.orchestrator: TaskOrchestrator | None = None
        self.estop: EmergencyStopController | None = None
        self.startup_integrity_error: str | None = None

        if self.keys.is_initialized:
            try:
                self.keys.unlock_with_dpapi()
                self._wire_unlocked_services()
            except Exception as exc:
                self.startup_integrity_error = self.redactor.scrub_text(
                    f"Startup unlock/audit check failed: {type(exc).__name__}"
                )

    def _wire_unlocked_services(self) -> None:
        self.audit = AuditLogger(
            db_path=self.config.data_dir / "audit.db",
            key_manager=self.keys,
            redactor=self.redactor,
            vault=self.vault,
        )
        self.audit.verify_chain()
        self.pep = PolicyEnforcementPoint(
            audit_logger=self.audit,
            redactor=self.redactor,
            sessions=self.sessions,
            confirmations=self.confirmations,
        )
        self.gateway = ModelGateway(
            pep=self.pep,
            ram_governor=self.ram_governor,
            local_runtime=self.local_runtime,
            redactor=self.redactor,
            cloud_adapters={
                "gemini": self.gemini,
                "openai_compatible": self.openai_compat,
            },
        )
        self.orchestrator = TaskOrchestrator(gateway=self.gateway, redactor=self.redactor)
        self.estop = EmergencyStopController(
            pep=self.pep,
            audit_logger=self.audit,
            orchestrator=self.orchestrator,
            local_runtime=self.local_runtime,
        )
        self.startup_integrity_error = None

    def register_pipe_session(self, pipe_sess: PipeSession) -> None:
        """Bind Named Pipe session ID into the shared Tier 1 Core SessionRegistry."""
        self.sessions.create_session(
            session_id=pipe_sess.session_id,
            owner_sid=pipe_sess.client_sid,
            ttl_s=max(1.0, pipe_sess.expires_at - pipe_sess.created_at),
            idle_timeout_s=pipe_sess.idle_timeout_s,
        )

    def ensure_ready_services(self) -> None:
        if self.startup_integrity_error:
            raise HTTPException(status_code=503, detail=self.startup_integrity_error)
        if not self.recovery.is_onboarding_complete or self.pep is None or self.orchestrator is None:
            raise HTTPException(
                status_code=428,
                detail="Owner Recovery Key onboarding must be completed before accessing Core runtime.",
            )


class CompleteOnboardingBody(BaseModel):
    reentered_recovery_key: str = Field(min_length=20)
    offline_acknowledged: bool


class ExecuteRecoveryBody(BaseModel):
    recovery_key: str = Field(min_length=20)


class ChatMessageIn(BaseModel):
    role: str = Field(pattern="^(system|user|assistant)$")
    content: str = Field(min_length=1, max_length=32000)


class ChatRequestBody(BaseModel):
    messages: list[ChatMessageIn] = Field(min_length=1, max_length=64)
    route: str = "auto"
    local_model_id: str = "qwen2.5-3b-q4_k_m"
    cloud_model_name: str | None = None
    privacy_mode: PrivacyMode = PrivacyMode.LOCAL_ONLY
    incognito: bool = False
    tainted_external: bool = False
    allow_1_5b_fallback: bool = True
    max_tokens: int = Field(default=256, ge=1, le=2048)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    confirmation_id: str | None = None
    step_up_verified: bool = False


class ApprovalDecisionBody(BaseModel):
    approve: bool
    step_up_verified: bool = False


class StepUpRequestBody(BaseModel):
    reason: str = Field(min_length=3, max_length=240)


class ProviderKeyBody(BaseModel):
    provider_id: str = Field(pattern="^(gemini|openai_compatible)$")
    api_key: str = Field(min_length=8, max_length=512)
    confirmation_id: str | None = None
    step_up_verified: bool = False


class EstopTriggerBody(BaseModel):
    reason: str = Field(default="Owner triggered Emergency Stop", max_length=240)
    during_r3_r4: bool = False
    anomaly_detected: bool = False
    grace_timeout_s: float = Field(default=3.0, ge=0.1, le=10.0)


class EstopResumeBody(BaseModel):
    owner_confirmed_ui: bool
    step_up_verified: bool = False


def _bridge_session_id(request: Request) -> str | None:
    ext = request.scope.get("extensions", {}).get("arei_bridge")
    if isinstance(ext, dict):
        sid = ext.get("session_id")
        return str(sid) if sid else None
    return None


def create_core_app(runtime: CoreRuntime) -> FastAPI:
    """Create the Phase 1 Core FastAPI ASGI application."""
    app = FastAPI(title="A-Rei Core Runtime (areid)", version="0.1.0")

    @app.get("/v1/health")
    async def health() -> dict[str, Any]:
        snap = runtime.ram_governor.snapshot()
        hello = await check_hello_status()
        primary_hk = probe_hotkey(runtime.config.primary_hotkey, probe_id=0xBA12)
        fallback_hk = probe_hotkey(runtime.config.fallback_hotkey, probe_id=0xBA11)
        return {
            "status": "degraded" if runtime.startup_integrity_error else "ok",
            "startup_integrity_error": runtime.startup_integrity_error,
            "onboarding_complete": runtime.recovery.is_onboarding_complete,
            "keys_initialized": runtime.keys.is_initialized,
            "system_state": runtime.pep.system_state.value if runtime.pep else "UNINITIALIZED",
            "estop": runtime.estop.status() if runtime.estop else None,
            "ram": {
                "total_gib": snap.total_gib,
                "available_gib": snap.available_gib,
                "used_pct": snap.used_pct,
                "3b_required_gib": runtime.ram_governor.required_available_gib(
                    DEFAULT_MODEL_PROFILES["qwen2.5-3b-q4_k_m"]
                ),
                "1_5b_required_gib": runtime.ram_governor.required_available_gib(
                    DEFAULT_MODEL_PROFILES["qwen2.5-1.5b-q4_k_m"]
                ),
            },
            "local_model": runtime.local_runtime.get_status(),
            "hello": {
                "api_available": hello.api_available,
                "owner_enrolled": hello.owner_enrolled,
                "readiness": hello.readiness.value,
                "fallback_available": hello.fallback_available,
            },
            "hotkeys": {
                "primary": {
                    "chord": primary_hk.chord,
                    "available": primary_hk.available,
                    "win32_error": primary_hk.win32_error,
                },
                "fallback": {
                    "chord": fallback_hk.chord,
                    "available": fallback_hk.available,
                    "win32_error": fallback_hk.win32_error,
                },
            },
        }

    @app.post("/v1/onboarding/recovery/begin")
    async def onboarding_begin() -> dict[str, Any]:
        try:
            res = runtime.recovery.begin_onboarding()
            if runtime.pep is None and runtime.keys.has_active_keys:
                runtime._wire_unlocked_services()
            return res
        except RecoveryError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/onboarding/recovery/complete")
    async def onboarding_complete(body: CompleteOnboardingBody) -> dict[str, Any]:
        try:
            state = runtime.recovery.complete_onboarding(
                reentered_recovery_key=body.reentered_recovery_key,
                offline_acknowledged=body.offline_acknowledged,
            )
            if runtime.pep is None and runtime.keys.has_active_keys:
                runtime._wire_unlocked_services()
            assert runtime.audit is not None
            runtime.audit.append_event(
                actor_type="owner",
                actor_id="owner",
                action_type="security.onboarding_completed",
                target_summary="Offline Master Recovery Key ceremony verified",
                risk_tier="R4",
                autonomy_level=int(AutonomyLevel.L2),
                auth_tier_used="TIER_1",
                policy_decision="ALLOW",
                outcome_status="ONBOARDING_VERIFIED",
            )
            return {"initialized": state.initialized, "verified_complete": state.verified_complete}
        except RecoveryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/recovery/execute")
    async def execute_recovery(body: ExecuteRecoveryBody) -> dict[str, Any]:
        ok, outcome = await runtime.step_up.verify_fresh("Authorize Owner Master Recovery")
        if not ok:
            raise HTTPException(status_code=403, detail=f"Tier 3 step-up required ({outcome.value}).")
        try:
            revoked = runtime.recovery.execute_recovery(
                recovery_key=body.recovery_key,
                step_up_verified=True,
                sessions=runtime.sessions,
                audit_logger=runtime.audit,
            )
            if runtime.pep is None:
                runtime._wire_unlocked_services()
            return {"status": "recovered", "revoked_sessions": revoked}
        except (RecoveryError, AuditIntegrityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/chat")
    async def chat(body: ChatRequestBody, request: Request) -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.orchestrator is not None
        gw_req = GatewayRequest(
            messages=tuple(ChatMessage(role=m.role, content=m.content) for m in body.messages),
            session_id=_bridge_session_id(request),
            route=body.route,
            local_model_id=body.local_model_id,
            cloud_model_name=body.cloud_model_name,
            privacy_mode=body.privacy_mode,
            incognito=body.incognito,
            tainted_external=body.tainted_external,
            allow_1_5b_fallback=body.allow_1_5b_fallback,
            max_tokens=body.max_tokens,
            temperature=body.temperature,
            confirmation_id=body.confirmation_id,
            step_up_verified=body.step_up_verified,
        )
        task = await runtime.orchestrator.run_chat(gw_req)
        out: dict[str, Any] = {
            "task_id": task.task_id,
            "phase": task.phase.value,
            "phase_history": task.phase_history,
            "error_code": task.error_code,
            "error_detail": task.error_detail,
            "challenge_id": task.challenge_id,
            "required_auth_tier": task.required_auth_tier,
        }
        if task.result is not None:
            out["result"] = {
                "route_used": task.result.route_used,
                "provider_id": task.result.provider_id,
                "model_name": task.result.model_name,
                "text": task.result.text,
                "latency_ms": task.result.latency_ms,
                "usage": {
                    "prompt_tokens": task.result.usage.prompt_tokens,
                    "completion_tokens": task.result.usage.completion_tokens,
                    "total_tokens": task.result.usage.total_tokens,
                    "estimated_cost_usd": task.result.usage.estimated_cost_usd,
                },
                "privacy_mode": task.result.privacy_mode.value,
                "incognito": task.result.incognito,
                "fallback_note": task.result.fallback_note,
                "warnings": list(task.result.warnings),
            }
        return out

    @app.post("/v1/auth/step-up")
    async def run_step_up(body: StepUpRequestBody) -> dict[str, Any]:
        ok, outcome = await runtime.step_up.verify_fresh(body.reason)
        return {"verified": ok, "outcome": outcome.value}

    @app.get("/v1/approvals/pending")
    async def list_pending_approvals() -> dict[str, Any]:
        return {
            "pending": [
                {
                    "challenge_id": c.challenge_id,
                    "actor_id": c.actor_id,
                    "action_type": c.action_type,
                    "target_summary": c.target_summary,
                    "risk_tier": c.risk_tier.label,
                    "required_auth_tier": c.required_auth_tier.value,
                    "consequences": c.consequences,
                    "expires_at": c.expires_at,
                }
                for c in runtime.confirmations.list_pending()
            ]
        }

    @app.post("/v1/approvals/{challenge_id}/decide")
    async def decide_approval(challenge_id: str, body: ApprovalDecisionBody) -> dict[str, Any]:
        try:
            # Named Pipe authenticated native Tauri UI request
            ch = runtime.confirmations.submit_trusted_ui_decision(
                challenge_id,
                approve=body.approve,
                from_trusted_ui=True,
                step_up_verified=body.step_up_verified,
            )
            return {"challenge_id": ch.challenge_id, "approved": ch.approved, "denied": ch.denied}
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/v1/providers/status")
    async def provider_status() -> dict[str, Any]:
        return {
            "gemini_configured": runtime.gemini.has_api_key(),
            "openai_compatible_configured": runtime.openai_compat.has_api_key(),
        }

    @app.post("/v1/providers/key")
    async def set_provider_key(body: ProviderKeyBody, request: Request) -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.pep is not None
        vault_key = (
            "provider-gemini-api-key" if body.provider_id == "gemini" else "provider-openai-api-key"
        )
        # Ensure L3 execution eligibility for owner capability if still L2 when setting own provider key
        if runtime.pep.policies.get_level("owner", "owner", "default") < AutonomyLevel.L3:
            runtime.pep.policies.set_level(
                actor_type="owner",
                actor_id="owner",
                workspace_id="default",
                level=AutonomyLevel.L3,
                owner_authorized=True,
            )
        req = ActionRequest(
            actor_type="owner",
            actor_id="owner",
            workspace_id="default",
            action_type="security.credential_write",
            target=f"vault:{vault_key}",
            security_sensitive=True,
        )
        try:
            ticket = runtime.pep.evaluate_and_issue(
                req,
                session_id=_bridge_session_id(request),
                confirmation_id=body.confirmation_id,
                step_up_verified=body.step_up_verified,
            )
            runtime.pep.tickets.verify_and_consume(
                ticket,
                actor_id="owner",
                action_type="security.credential_write",
                target=f"vault:{vault_key}",
                workspace_id="default",
            )
        except AuthorizationRequiredError as auth_req:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "AuthorizationRequiredError",
                    "required_auth_tier": auth_req.required_auth_tier,
                    "risk_tier": auth_req.risk_tier,
                    "challenge_id": auth_req.challenge_id,
                },
            ) from auth_req
        except PolicyDeniedError as deny_err:
            raise HTTPException(status_code=403, detail=str(deny_err)) from deny_err

        runtime.redactor.register_secret(body.api_key)
        runtime.vault.set_secret(vault_key, body.api_key.encode("utf-8"))
        return {"provider_id": body.provider_id, "configured": True}

    @app.delete("/v1/providers/key/{provider_id}")
    async def delete_provider_key(provider_id: str) -> dict[str, Any]:
        vault_key = (
            "provider-gemini-api-key"
            if provider_id == "gemini"
            else "provider-openai-api-key"
        )
        deleted = runtime.vault.delete_secret(vault_key)
        return {"provider_id": provider_id, "deleted": deleted}

    @app.post("/v1/models/unload")
    async def unload_local_model() -> dict[str, Any]:
        state = await runtime.local_runtime.unload(reason="owner_requested")
        return {"state": state.value}

    @app.get("/v1/usage")
    async def usage_summary() -> dict[str, Any]:
        return runtime.gateway.get_usage_summary() if runtime.gateway else {}

    @app.get("/v1/audit/recent")
    async def audit_recent(limit: int = 25) -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.audit is not None
        return {"events": runtime.audit.list_recent_events(limit=min(max(limit, 1), 100))}

    @app.post("/v1/audit/verify")
    async def audit_verify() -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.audit is not None
        try:
            count = runtime.audit.verify_chain()
            return {"valid": True, "verified_events": count}
        except AuditIntegrityError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/estop/trigger")
    async def estop_trigger(body: EstopTriggerBody) -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.estop is not None
        return await runtime.estop.trigger_and_confirm(
            reason=body.reason,
            during_r3_r4=body.during_r3_r4,
            anomaly_detected=body.anomaly_detected,
            grace_timeout_s=body.grace_timeout_s,
        )

    @app.get("/v1/estop/status")
    async def estop_status() -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.estop is not None
        return runtime.estop.status()

    @app.post("/v1/estop/resume")
    async def estop_resume(body: EstopResumeBody) -> dict[str, Any]:
        runtime.ensure_ready_services()
        assert runtime.estop is not None
        try:
            return runtime.estop.resume(
                owner_confirmed_ui=body.owner_confirmed_ui,
                step_up_verified=body.step_up_verified,
                run_integrity_check=True,
            )
        except (PolicyDeniedError, AuditIntegrityError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    return app
