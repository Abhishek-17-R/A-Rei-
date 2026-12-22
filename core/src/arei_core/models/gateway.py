"""In-House Model Gateway enforcing D-06C/D-08D privacy, PEP tickets, RAM limits, and routing."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Sequence

from arei_core.security import (
    ActionRequest,
    PolicyEnforcementPoint,
    SecretRedactor,
)

from .errors import CloudBlockedError, ModelGatewayError, RamAdmissionDeniedError
from .llama_runtime import LlamaServerManager
from .providers import ChatMessage, CloudProviderAdapter, ProviderResponse, UsageStats
from .ram_governor import RamGovernor


class PrivacyMode(StrEnum):
    LOCAL_ONLY = "LOCAL_ONLY"
    CLOUD_ALLOWED_REDACTED = "CLOUD_ALLOWED_REDACTED"


@dataclass(frozen=True)
class GatewayRequest:
    messages: tuple[ChatMessage, ...]
    actor_type: str = "owner"
    actor_id: str = "owner"
    workspace_id: str = "default"
    session_id: str | None = None
    route: str = "auto"  # "auto" | "local" | "gemini" | "openai_compatible" | custom provider_id
    local_model_id: str = "qwen2.5-3b-q4_k_m"
    cloud_model_name: str | None = None
    privacy_mode: PrivacyMode = PrivacyMode.LOCAL_ONLY
    incognito: bool = False
    tainted_external: bool = False
    allow_1_5b_fallback: bool = True
    max_tokens: int = 256
    temperature: float = 0.2
    confirmation_id: str | None = None
    step_up_verified: bool = False


@dataclass(frozen=True)
class GatewayResult:
    route_used: str
    provider_id: str
    model_name: str
    text: str
    usage: UsageStats
    latency_ms: float
    ticket_id: str
    privacy_mode: PrivacyMode
    incognito: bool
    fallback_note: str | None = None
    warnings: tuple[str, ...] = field(default_factory=tuple)


class ModelGateway:
    """Single policy- and privacy-enforcing router across local llama-server and cloud adapters."""

    def __init__(
        self,
        *,
        pep: PolicyEnforcementPoint,
        ram_governor: RamGovernor,
        local_runtime: LlamaServerManager,
        redactor: SecretRedactor,
        cloud_adapters: dict[str, CloudProviderAdapter] | None = None,
    ) -> None:
        self._pep = pep
        self._governor = ram_governor
        self._local = local_runtime
        self._redactor = redactor
        self._adapters: dict[str, CloudProviderAdapter] = dict(cloud_adapters or {})
        self._usage_lock = threading.Lock()
        self._usage_totals: dict[str, dict[str, float | int]] = {}

    def register_adapter(self, adapter: CloudProviderAdapter) -> None:
        self._adapters[adapter.provider_id] = adapter

    def _record_usage(self, provider_id: str, usage: UsageStats) -> None:
        with self._usage_lock:
            entry = self._usage_totals.setdefault(
                provider_id,
                {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost_usd": 0.0},
            )
            entry["requests"] = int(entry["requests"]) + 1
            entry["prompt_tokens"] = int(entry["prompt_tokens"]) + usage.prompt_tokens
            entry["completion_tokens"] = int(entry["completion_tokens"]) + usage.completion_tokens
            entry["total_tokens"] = int(entry["total_tokens"]) + usage.total_tokens
            entry["cost_usd"] = round(float(entry["cost_usd"]) + usage.estimated_cost_usd, 6)

    def get_usage_summary(self) -> dict[str, dict[str, float | int]]:
        with self._usage_lock:
            return {k: dict(v) for k, v in self._usage_totals.items()}

    def _assert_cloud_permitted(self, req: GatewayRequest) -> None:
        if req.incognito:
            raise CloudBlockedError("Incognito mode active: all outbound cloud AI requests are hard-blocked.")
        if req.privacy_mode == PrivacyMode.LOCAL_ONLY:
            raise CloudBlockedError("LOCAL_ONLY privacy policy active: outbound cloud AI requests are hard-blocked.")

    def _scrub_messages(self, messages: Sequence[ChatMessage]) -> list[ChatMessage]:
        return [
            ChatMessage(role=m.role, content=self._redactor.scrub_text(m.content))
            for m in messages
        ]

    async def infer(self, req: GatewayRequest) -> GatewayResult:
        clean_messages = self._scrub_messages(req.messages)
        route = req.route.strip().lower()

        # Hard-check privacy BEFORE any cloud path or adapter lookup
        if route not in ("auto", "local"):
            self._assert_cloud_permitted(req)
            adapter = self._adapters.get(route)
            if adapter is None:
                raise ModelGatewayError(f"Cloud provider '{route}' is not registered.")
            return await self._execute_cloud(req, adapter, clean_messages)

        # Try local inference first (for "local" and "auto")
        fallback_note: str | None = None
        try:
            return await self._execute_local(req, req.local_model_id, clean_messages, fallback_note=None)
        except RamAdmissionDeniedError as ram_err:
            if route == "auto" and req.allow_1_5b_fallback and req.local_model_id != "qwen2.5-1.5b-q4_k_m":
                try:
                    return await self._execute_local(
                        req,
                        "qwen2.5-1.5b-q4_k_m",
                        clean_messages,
                        fallback_note=f"Primary local model rejected by RAM Governor ({ram_err.reason_code}); fell back to 1.5B.",
                    )
                except RamAdmissionDeniedError:
                    pass
            if route == "auto" and req.privacy_mode == PrivacyMode.CLOUD_ALLOWED_REDACTED and not req.incognito:
                first_configured = next(
                    (a for a in self._adapters.values() if a.has_api_key()),
                    None,
                )
                if first_configured is not None:
                    return await self._execute_cloud(
                        req,
                        first_configured,
                        clean_messages,
                        fallback_note=f"Local model blocked by RAM Governor ({ram_err.reason_code}); routed to redacted cloud.",
                    )
            raise

    async def _execute_local(
        self,
        req: GatewayRequest,
        model_id: str,
        clean_messages: list[ChatMessage],
        *,
        fallback_note: str | None,
    ) -> GatewayResult:
        # 1. PEP admission & ExecutionTicket minting + single-use consumption
        action_req = ActionRequest(
            actor_type=req.actor_type,
            actor_id=req.actor_id,
            workspace_id=req.workspace_id,
            action_type="chat.local",
            target=f"local:{model_id}",
            incognito=req.incognito,
            tainted_external=req.tainted_external,
        )
        ticket = self._pep.evaluate_and_issue(
            action_req,
            session_id=req.session_id,
            confirmation_id=req.confirmation_id,
            step_up_verified=req.step_up_verified,
        )
        self._pep.tickets.verify_and_consume(
            ticket,
            actor_id=req.actor_id,
            action_type="chat.local",
            target=f"local:{model_id}",
            workspace_id=req.workspace_id,
        )

        # 2. Local llama-server invocation (enforces RAM Governor inside ensure_loaded)
        resp = await self._local.chat_completion(
            model_id=model_id,
            messages=clean_messages,
            max_tokens=req.max_tokens,
            temperature=req.temperature,
        )
        self._record_usage(resp.provider_id, resp.usage)
        return GatewayResult(
            route_used="local",
            provider_id=resp.provider_id,
            model_name=resp.model_name,
            text=resp.text,
            usage=resp.usage,
            latency_ms=resp.latency_ms,
            ticket_id=ticket.ticket_id,
            privacy_mode=req.privacy_mode,
            incognito=req.incognito,
            fallback_note=fallback_note,
            warnings=resp.warnings,
        )

    async def _execute_cloud(
        self,
        req: GatewayRequest,
        adapter: CloudProviderAdapter,
        clean_messages: list[ChatMessage],
        *,
        fallback_note: str | None = None,
    ) -> GatewayResult:
        self._assert_cloud_permitted(req)
        target_model = req.cloud_model_name or (
            "gemini-2.5-flash" if adapter.provider_id == "gemini" else "gpt-4o-mini"
        )
        action_req = ActionRequest(
            actor_type=req.actor_type,
            actor_id=req.actor_id,
            workspace_id=req.workspace_id,
            action_type="chat.cloud",
            target=f"cloud:{adapter.provider_id}:{target_model}",
            external_network=True,
            incognito=req.incognito,
            tainted_external=req.tainted_external,
        )
        ticket = self._pep.evaluate_and_issue(
            action_req,
            session_id=req.session_id,
            confirmation_id=req.confirmation_id,
            step_up_verified=req.step_up_verified,
        )
        self._pep.tickets.verify_and_consume(
            ticket,
            actor_id=req.actor_id,
            action_type="chat.cloud",
            target=f"cloud:{adapter.provider_id}:{target_model}",
            workspace_id=req.workspace_id,
        )

        resp: ProviderResponse = await adapter.generate(
            messages=clean_messages,
            model_name=target_model,
            max_tokens=req.max_tokens,
            temperature=req.temperature,
        )
        self._record_usage(resp.provider_id, resp.usage)
        return GatewayResult(
            route_used=adapter.provider_id,
            provider_id=resp.provider_id,
            model_name=resp.model_name,
            text=resp.text,
            usage=resp.usage,
            latency_ms=resp.latency_ms,
            ticket_id=ticket.ticket_id,
            privacy_mode=req.privacy_mode,
            incognito=req.incognito,
            fallback_note=fallback_note,
            warnings=resp.warnings,
        )
