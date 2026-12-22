"""Cloud AI provider adapters (Gemini API & OpenAI-compatible) with transport-edge key injection."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

import httpx

from arei_core.security import SecretRedactor
from arei_core.windows_bridge import CredentialVault

from .errors import ProviderAuthError, ProviderTransportError


@dataclass(frozen=True)
class ChatMessage:
    role: str  # "system" | "user" | "assistant"
    content: str


@dataclass(frozen=True)
class UsageStats:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0


@dataclass(frozen=True)
class ProviderResponse:
    provider_id: str
    model_name: str
    text: str
    usage: UsageStats
    latency_ms: float
    free_tier_privacy_warning: bool = False
    warnings: tuple[str, ...] = field(default_factory=tuple)


class CloudProviderAdapter:
    """Base interface for cloud/external provider adapters with vault-only key injection."""

    provider_id: str

    def __init__(
        self,
        *,
        vault: CredentialVault,
        redactor: SecretRedactor,
        vault_key_name: str,
        timeout_s: float = 45.0,
        client_factory: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        self._vault = vault
        self._redactor = redactor
        self._vault_key_name = vault_key_name
        self._timeout_s = timeout_s
        self._client_factory = client_factory

    def has_api_key(self) -> bool:
        return self._vault.get_secret(self._vault_key_name) is not None

    def _load_key_at_edge(self) -> str:
        raw = self._vault.get_secret(self._vault_key_name)
        if not raw:
            raise ProviderAuthError(
                f"API key for '{self.provider_id}' is not configured in Windows Credential Vault."
            )
        key = raw.decode("utf-8", errors="strict").strip()
        if not key:
            raise ProviderAuthError(f"Stored API key for '{self.provider_id}' is empty.")
        self._redactor.register_secret(key)
        return key

    def _build_client(self) -> httpx.AsyncClient:
        if self._client_factory is not None:
            return self._client_factory()
        return httpx.AsyncClient(timeout=httpx.Timeout(self._timeout_s, connect=10.0))

    async def generate(
        self,
        *,
        messages: Sequence[ChatMessage],
        model_name: str,
        max_tokens: int = 512,
        temperature: float = 0.2,
    ) -> ProviderResponse:
        raise NotImplementedError


class GeminiAdapter(CloudProviderAdapter):
    """Official Google Gemini API developer adapter (never assumes consumer subscription)."""

    provider_id = "gemini"

    def __init__(
        self,
        *,
        vault: CredentialVault,
        redactor: SecretRedactor,
        vault_key_name: str = "provider-gemini-api-key",
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        paid_tier_declared: bool = False,
        timeout_s: float = 45.0,
        client_factory: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        super().__init__(
            vault=vault,
            redactor=redactor,
            vault_key_name=vault_key_name,
            timeout_s=timeout_s,
            client_factory=client_factory,
        )
        self._base_url = base_url.rstrip("/")
        self._paid_tier_declared = paid_tier_declared

    async def generate(
        self,
        *,
        messages: Sequence[ChatMessage],
        model_name: str = "gemini-2.5-flash",
        max_tokens: int = 512,
        temperature: float = 0.2,
    ) -> ProviderResponse:
        api_key = self._load_key_at_edge()
        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []
        for msg in messages:
            clean_text = self._redactor.scrub_text(msg.content)
            if msg.role == "system":
                system_parts.append(clean_text)
            else:
                role = "model" if msg.role == "assistant" else "user"
                contents.append({"role": role, "parts": [{"text": clean_text}]})

        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"maxOutputTokens": max_tokens, "temperature": temperature},
        }
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}

        url = f"{self._base_url}/models/{model_name}:generateContent"
        start = time.perf_counter()
        try:
            async with self._build_client() as client:
                resp = await client.post(
                    url,
                    headers={"x-goog-api-key": api_key, "content-type": "application/json"},
                    json=body,
                )
        except httpx.TimeoutException as exc:
            raise ProviderTransportError(
                self._redactor.scrub_text(f"Gemini API request timed out: {type(exc).__name__}")
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderTransportError(
                self._redactor.scrub_text(f"Gemini API transport failure: {type(exc).__name__}")
            ) from exc

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if resp.status_code in (401, 403):
            raise ProviderAuthError("Gemini API authentication failed (check developer API key/quotas).")
        if resp.status_code >= 400:
            raise ProviderTransportError(
                self._redactor.scrub_text(f"Gemini API returned HTTP {resp.status_code}.")
            )

        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            raise ProviderTransportError("Gemini API returned no completion candidates.")
        parts = candidates[0].get("content", {}).get("parts", [])
        text = "".join(str(p.get("text", "")) for p in parts)
        meta = data.get("usageMetadata") or {}
        prompt_tok = int(meta.get("promptTokenCount", 0))
        comp_tok = int(meta.get("candidatesTokenCount", 0))
        total_tok = int(meta.get("totalTokenCount", prompt_tok + comp_tok))
        warnings: list[str] = []
        if not self._paid_tier_declared:
            warnings.append(
                "Gemini API Free Tier Notice: Google may log/use free-tier prompts for product improvement. "
                "Use LOCAL_ONLY or Incognito for private content."
            )
        return ProviderResponse(
            provider_id=self.provider_id,
            model_name=model_name,
            text=text,
            usage=UsageStats(
                prompt_tokens=prompt_tok,
                completion_tokens=comp_tok,
                total_tokens=total_tok,
                estimated_cost_usd=0.0,
            ),
            latency_ms=elapsed_ms,
            free_tier_privacy_warning=not self._paid_tier_declared,
            warnings=tuple(warnings),
        )


class OpenAICompatibleAdapter(CloudProviderAdapter):
    """Generic OpenAI-compatible /chat/completions adapter (OpenAI, DeepSeek, Groq, external Ollama)."""

    def __init__(
        self,
        *,
        provider_id: str = "openai_compatible",
        base_url: str = "https://api.openai.com/v1",
        vault: CredentialVault,
        redactor: SecretRedactor,
        vault_key_name: str = "provider-openai-api-key",
        require_api_key: bool = True,
        cost_per_1k_input_usd: float = 0.0,
        cost_per_1k_output_usd: float = 0.0,
        timeout_s: float = 45.0,
        client_factory: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        super().__init__(
            vault=vault,
            redactor=redactor,
            vault_key_name=vault_key_name,
            timeout_s=timeout_s,
            client_factory=client_factory,
        )
        self.provider_id = provider_id
        self._base_url = base_url.rstrip("/")
        self._require_api_key = require_api_key
        self._cost_in = cost_per_1k_input_usd
        self._cost_out = cost_per_1k_output_usd

    async def generate(
        self,
        *,
        messages: Sequence[ChatMessage],
        model_name: str = "gpt-4o-mini",
        max_tokens: int = 512,
        temperature: float = 0.2,
    ) -> ProviderResponse:
        headers: dict[str, str] = {"content-type": "application/json"}
        if self._require_api_key:
            api_key = self._load_key_at_edge()
            headers["authorization"] = f"Bearer {api_key}"

        payload = {
            "model": model_name,
            "messages": [
                {"role": m.role, "content": self._redactor.scrub_text(m.content)}
                for m in messages
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": False,
        }
        url = f"{self._base_url}/chat/completions"
        start = time.perf_counter()
        try:
            async with self._build_client() as client:
                resp = await client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise ProviderTransportError(
                self._redactor.scrub_text(f"{self.provider_id} timed out: {type(exc).__name__}")
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderTransportError(
                self._redactor.scrub_text(f"{self.provider_id} transport error: {type(exc).__name__}")
            ) from exc

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if resp.status_code in (401, 403):
            raise ProviderAuthError(f"{self.provider_id} authentication failed.")
        if resp.status_code >= 400:
            raise ProviderTransportError(
                self._redactor.scrub_text(f"{self.provider_id} returned HTTP {resp.status_code}.")
            )

        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise ProviderTransportError(f"{self.provider_id} returned empty choices.")
        text = str(choices[0].get("message", {}).get("content", ""))
        usage_raw = data.get("usage") or {}
        prompt_tok = int(usage_raw.get("prompt_tokens", 0))
        comp_tok = int(usage_raw.get("completion_tokens", 0))
        total_tok = int(usage_raw.get("total_tokens", prompt_tok + comp_tok))
        est_cost = round(
            (prompt_tok / 1000.0) * self._cost_in + (comp_tok / 1000.0) * self._cost_out,
            6,
        )
        return ProviderResponse(
            provider_id=self.provider_id,
            model_name=model_name,
            text=text,
            usage=UsageStats(
                prompt_tokens=prompt_tok,
                completion_tokens=comp_tok,
                total_tokens=total_tok,
                estimated_cost_usd=est_cost,
            ),
            latency_ms=elapsed_ms,
        )
