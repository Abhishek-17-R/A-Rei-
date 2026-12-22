"""M1.3 tests: RAM Governor admission, llama-server lifecycle, cloud privacy hard-blocks, and secret isolation."""
from __future__ import annotations

import asyncio
import json
import secrets
from pathlib import Path

import httpx
import pytest

from arei_core.models import (
    DEFAULT_MODEL_PROFILES,
    ChatMessage,
    CloudBlockedError,
    GatewayRequest,
    GeminiAdapter,
    LlamaServerConfig,
    LlamaServerManager,
    ModelGateway,
    OpenAICompatibleAdapter,
    PrivacyMode,
    ProviderAuthError,
    ProviderTransportError,
    RamAdmissionDeniedError,
    RamGovernor,
    RamGovernorConfig,
    RamSnapshot,
    WorkerState,
    default_memory_probe,
)
from arei_core.security import (
    REDACTED_TOKEN,
    AuditLogger,
    ConfirmationManager,
    KeyHierarchyManager,
    PolicyEnforcementPoint,
    RecoveryCeremonyManager,
    SecretRedactor,
    SessionRegistry,
)
from arei_core.windows_bridge import CredentialVault


def _cleanup_vault(vault: CredentialVault) -> None:
    for k in vault.list_keys():
        vault.delete_secret(k)


def _make_pep(tmp_path: Path, vault: CredentialVault, redactor: SecretRedactor) -> tuple[PolicyEnforcementPoint, SessionRegistry, AuditLogger]:
    keys = KeyHierarchyManager(data_dir=tmp_path / "keys", vault=vault)
    recovery = RecoveryCeremonyManager(key_manager=keys, redactor=redactor)
    info = recovery.begin_onboarding()
    recovery.complete_onboarding(
        reentered_recovery_key=str(info["recovery_key_one_time"]),
        offline_acknowledged=True,
    )
    audit = AuditLogger(db_path=tmp_path / "audit.db", key_manager=keys, redactor=redactor, vault=vault)
    sessions = SessionRegistry()
    confirmations = ConfirmationManager()
    pep = PolicyEnforcementPoint(
        audit_logger=audit,
        redactor=redactor,
        sessions=sessions,
        confirmations=confirmations,
    )
    return pep, sessions, audit


def test_ram_governor_admission_formula_7b_block_and_pressure() -> None:
    snap_state = {"snap": RamSnapshot(total_gib=15.69, available_gib=4.20, used_pct=73.2)}
    gov = RamGovernor(
        config=RamGovernorConfig(),
        mem_probe_fn=lambda: snap_state["snap"],
    )

    # 7B disabled by default even if 12 GiB were free
    snap_state["snap"] = RamSnapshot(total_gib=15.69, available_gib=12.0, used_pct=23.5)
    d_7b = gov.evaluate_admission(DEFAULT_MODEL_PROFILES["qwen2.5-7b-q4_k_m"])
    assert d_7b.allowed is False
    assert d_7b.reason_code == "DENIED_7B_DISABLED_BY_DEFAULT"

    # Even with explicit 7B override, < 9.20 GiB must be rejected cleanly
    gov.config.allow_7b_override = True
    snap_state["snap"] = RamSnapshot(total_gib=15.69, available_gib=8.80, used_pct=43.9)
    d_7b_low = gov.evaluate_admission(DEFAULT_MODEL_PROFILES["qwen2.5-7b-q4_k_m"])
    assert d_7b_low.allowed is False
    assert d_7b_low.reason_code == "DENIED_INSUFFICIENT_RAM"

    # 3B baseline requires 3.28 + 1.50 + 0.50 = 5.28 GiB
    snap_state["snap"] = RamSnapshot(total_gib=15.69, available_gib=4.50, used_pct=71.3)
    d_3b_low = gov.evaluate_admission(DEFAULT_MODEL_PROFILES["qwen2.5-3b-q4_k_m"])
    assert d_3b_low.allowed is False
    assert d_3b_low.required_available_gib == pytest.approx(5.28, abs=0.01)

    snap_state["snap"] = RamSnapshot(total_gib=15.69, available_gib=5.60, used_pct=64.3)
    d_3b_ok = gov.evaluate_admission(DEFAULT_MODEL_PROFILES["qwen2.5-3b-q4_k_m"])
    assert d_3b_ok.allowed is True

    # Used percentage >= 92% forces pressure unload
    snap_state["snap"] = RamSnapshot(total_gib=15.69, available_gib=1.20, used_pct=92.4)
    under_pressure, _ = gov.pressure_unload_needed()
    assert under_pressure is True


def test_model_gateway_local_only_and_incognito_zero_outbound_http(tmp_path: Path) -> None:
    vault = CredentialVault(prefix=f"A-Rei-Test-M13-Priv-{secrets.token_hex(4)}:")
    redactor = SecretRedactor()
    outbound_calls: list[str] = []

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        outbound_calls.append(str(request.url))
        return httpx.Response(200, json={})

    try:
        pep, sessions, _audit = _make_pep(tmp_path, vault, redactor)
        sess = sessions.create_session()
        vault.set_secret("provider-gemini-api-key", b"AIzaSyMockGeminiSecretKey1234567890")
        vault.set_secret("provider-openai-api-key", b"sk-mock-openai-key-1234567890123456")

        gov = RamGovernor(
            mem_probe_fn=lambda: RamSnapshot(total_gib=15.69, available_gib=2.10, used_pct=86.6)
        )
        local = LlamaServerManager(ram_governor=gov, redactor=redactor)
        gemini = GeminiAdapter(
            vault=vault,
            redactor=redactor,
            client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_transport)),
        )
        openai_compat = OpenAICompatibleAdapter(
            vault=vault,
            redactor=redactor,
            client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_transport)),
        )
        gw = ModelGateway(
            pep=pep,
            ram_governor=gov,
            local_runtime=local,
            redactor=redactor,
            cloud_adapters={"gemini": gemini, "openai_compatible": openai_compat},
        )

        # 1. Explicit cloud route blocked under LOCAL_ONLY -> 0 outbound HTTP calls
        with pytest.raises(CloudBlockedError):
            asyncio.run(
                gw.infer(
                    GatewayRequest(
                        messages=(ChatMessage("user", "hello"),),
                        session_id=sess.session_id,
                        route="gemini",
                        privacy_mode=PrivacyMode.LOCAL_ONLY,
                    )
                )
            )
        assert outbound_calls == []

        # 2. Explicit cloud route blocked under Incognito even when privacy_mode=CLOUD_ALLOWED_REDACTED
        with pytest.raises(CloudBlockedError):
            asyncio.run(
                gw.infer(
                    GatewayRequest(
                        messages=(ChatMessage("user", "hello"),),
                        session_id=sess.session_id,
                        route="openai_compatible",
                        privacy_mode=PrivacyMode.CLOUD_ALLOWED_REDACTED,
                        incognito=True,
                    )
                )
            )
        assert outbound_calls == []

        # 3. Auto route under LOCAL_ONLY when RAM rejects both 3B & 1.5B must NOT leak to cloud!
        with pytest.raises(RamAdmissionDeniedError):
            asyncio.run(
                gw.infer(
                    GatewayRequest(
                        messages=(ChatMessage("user", "hello"),),
                        session_id=sess.session_id,
                        route="auto",
                        privacy_mode=PrivacyMode.LOCAL_ONLY,
                    )
                )
            )
        assert outbound_calls == []
    finally:
        _cleanup_vault(vault)


def test_cloud_adapters_secret_isolation_redaction_warnings_and_timeouts(tmp_path: Path) -> None:
    vault = CredentialVault(prefix=f"A-Rei-Test-M13-Cloud-{secrets.token_hex(4)}:")
    redactor = SecretRedactor()
    captured_requests: list[tuple[str, dict[str, str], dict]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        headers = {k.lower(): v for k, v in request.headers.items()}
        captured_requests.append((str(request.url), headers, body))
        if "generativelanguage" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": "Gemini sanitized reply"}]}}],
                    "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 8, "totalTokenCount": 20},
                },
            )
        if "timeout-host" in str(request.url):
            raise httpx.ReadTimeout("simulated timeout", request=request)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "OpenAI-compat reply"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    try:
        pep, sessions, audit = _make_pep(tmp_path, vault, redactor)
        sess = sessions.create_session()
        gemini_secret = "AIzaSyTestVaultOnlyKey1234567890ABCDEF"
        openai_secret = "sk-test-vault-only-9876543210ABCDEF"
        vault.set_secret("provider-gemini-api-key", gemini_secret.encode("utf-8"))
        vault.set_secret("provider-openai-api-key", openai_secret.encode("utf-8"))

        gov = RamGovernor(mem_probe_fn=lambda: RamSnapshot(15.69, 2.0, 87.2))
        local = LlamaServerManager(ram_governor=gov, redactor=redactor)
        gemini = GeminiAdapter(
            vault=vault,
            redactor=redactor,
            paid_tier_declared=False,
            client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler)),
        )
        openai_compat = OpenAICompatibleAdapter(
            vault=vault,
            redactor=redactor,
            cost_per_1k_input_usd=0.001,
            cost_per_1k_output_usd=0.002,
            client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler)),
        )
        timeout_adapter = OpenAICompatibleAdapter(
            provider_id="timeout_provider",
            base_url="https://timeout-host.invalid/v1",
            vault=vault,
            redactor=redactor,
            vault_key_name="provider-openai-api-key",
            client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler)),
        )
        gw = ModelGateway(
            pep=pep,
            ram_governor=gov,
            local_runtime=local,
            redactor=redactor,
            cloud_adapters={
                "gemini": gemini,
                "openai_compatible": openai_compat,
                "timeout_provider": timeout_adapter,
            },
        )

        # Prompt contains an embedded secret that MUST be redacted before outbound HTTP
        res_gem = asyncio.run(
            gw.infer(
                GatewayRequest(
                    messages=(ChatMessage("user", "Check key sk-user-inline-secret-1234567890"),),
                    session_id=sess.session_id,
                    route="gemini",
                    privacy_mode=PrivacyMode.CLOUD_ALLOWED_REDACTED,
                )
            )
        )
        assert res_gem.text == "Gemini sanitized reply"
        assert res_gem.warnings and "Free Tier" in res_gem.warnings[0]
        gem_url, gem_headers, gem_body = captured_requests[0]
        assert gemini_secret not in gem_url
        assert gem_headers.get("x-goog-api-key") == gemini_secret
        sent_text = gem_body["contents"][0]["parts"][0]["text"]
        assert "sk-user-inline-secret" not in sent_text
        assert REDACTED_TOKEN in sent_text

        # OpenAI-compatible usage & cost calculation
        res_oai = asyncio.run(
            gw.infer(
                GatewayRequest(
                    messages=(ChatMessage("user", "Summarize status"),),
                    session_id=sess.session_id,
                    route="openai_compatible",
                    privacy_mode=PrivacyMode.CLOUD_ALLOWED_REDACTED,
                )
            )
        )
        assert res_oai.usage.total_tokens == 15
        assert res_oai.usage.estimated_cost_usd > 0.0

        # Ensure API keys never entered audit logs or gateway usage summary
        usage_json = json.dumps(gw.get_usage_summary())
        assert gemini_secret not in usage_json and openai_secret not in usage_json
        for evt in audit.list_recent_events(20):
            s = json.dumps(evt)
            assert gemini_secret not in s and openai_secret not in s

        # Timeout failure handled cleanly without leaking keys
        with pytest.raises(ProviderTransportError):
            asyncio.run(
                gw.infer(
                    GatewayRequest(
                        messages=(ChatMessage("user", "ping"),),
                        session_id=sess.session_id,
                        route="timeout_provider",
                        privacy_mode=PrivacyMode.CLOUD_ALLOWED_REDACTED,
                    )
                )
            )

        # Missing key raises ProviderAuthError
        vault.delete_secret("provider-gemini-api-key")
        with pytest.raises(ProviderAuthError):
            asyncio.run(
                gw.infer(
                    GatewayRequest(
                        messages=(ChatMessage("user", "ping"),),
                        session_id=sess.session_id,
                        route="gemini",
                        privacy_mode=PrivacyMode.CLOUD_ALLOWED_REDACTED,
                    )
                )
            )
    finally:
        _cleanup_vault(vault)


def test_real_llama_server_lifecycle_and_safe_unload(tmp_path: Path) -> None:
    """Live local llama-server test guarded honestly by real host available RAM."""
    snap = default_memory_probe()
    gov = RamGovernor(config=RamGovernorConfig())
    # Choose 1.5B (~3.64 GiB threshold) if RAM permits so desktop impact stays minimal during CI
    profile_1_5b = DEFAULT_MODEL_PROFILES["qwen2.5-1.5b-q4_k_m"]
    decision = gov.evaluate_admission(profile_1_5b)
    if not decision.allowed:
        pytest.skip(
            f"Skipping live llama-server spawn: host currently has {snap.available_gib:.2f} GiB free "
            f"(below {decision.required_available_gib:.2f} GiB required for 1.5B safe admission)."
        )

    redactor = SecretRedactor()
    mgr = LlamaServerManager(
        ram_governor=gov,
        redactor=redactor,
        config=LlamaServerConfig(threads=4, startup_timeout_s=30.0),
    )

    async def _run() -> None:
        try:
            resp = await mgr.chat_completion(
                model_id="qwen2.5-1.5b-q4_k_m",
                messages=[ChatMessage("user", "Reply with exactly: OK")],
                max_tokens=12,
                temperature=0.0,
            )
            assert resp.provider_id == "local_llama"
            assert len(resp.text.strip()) > 0
            assert mgr.state == WorkerState.READY
            status = mgr.get_status()
            assert float(status["rss_gib"]) > 0.2
        finally:
            final_state = await mgr.unload(reason="test_complete")
            assert final_state == WorkerState.STOPPED
            assert mgr.worker_pid is None

    asyncio.run(_run())


def test_llama_manager_idle_pressure_and_gateway_auto_fallback(tmp_path: Path) -> None:
    """Deterministic coverage of idle TTL / pressure unload, cancellation states, and auto-fallback."""
    import subprocess
    import sys

    vault = CredentialVault(prefix=f"A-Rei-Test-M13-Auto-{secrets.token_hex(4)}:")
    redactor = SecretRedactor()
    clock_now = [1000.0]
    snap_now = [RamSnapshot(total_gib=15.69, available_gib=4.10, used_pct=73.9)]  # blocks 3B (5.28), allows 1.5B (3.64)

    def _mock_cloud(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": "cloud fallback ok"}]}}],
                "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 3, "totalTokenCount": 8},
            },
        )

    try:
        pep, sessions, _audit = _make_pep(tmp_path, vault, redactor)
        sess = sessions.create_session()
        vault.set_secret("provider-gemini-api-key", b"AIzaSyAutoFallbackDummyKey1234567890")
        gov = RamGovernor(
            config=RamGovernorConfig(idle_unload_ttl_s=60.0),
            mem_probe_fn=lambda: snap_now[0],
            now_fn=lambda: clock_now[0],
        )
        local = LlamaServerManager(ram_governor=gov, redactor=redactor, now_fn=lambda: clock_now[0])

        # Simulate a live child worker process for idle TTL & pressure unload verification
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            local._proc = proc
            local._state = WorkerState.READY
            local._active_model_id = "qwen2.5-1.5b-q4_k_m"
            local._last_used_at = 1000.0
            gov.register_worker_pid("llama-server", proc.pid)

            # Before TTL & no pressure -> remains loaded
            assert asyncio.run(local.check_idle_or_pressure_unload()) is None
            assert local.state == WorkerState.READY

            # Advance clock past idle TTL -> cooperative cancellation + unload
            clock_now[0] = 1065.0
            assert asyncio.run(local.check_idle_or_pressure_unload()) == "idle_ttl"
            assert local.state == WorkerState.STOPPED
            assert local.worker_pid is None

            # Test explicit cancellation state separation: cancellation_requested -> unload -> STOPPED
            proc2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                local._proc = proc2
                local._state = WorkerState.INFERRING
                local.request_cancellation()
                assert local.state == WorkerState.CANCELLATION_REQUESTED
                assert asyncio.run(local.unload(reason="estop")) == WorkerState.STOPPED
            finally:
                if proc2.poll() is None:
                    proc2.kill()
                    proc2.wait(timeout=2)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)

        # Auto-fallback from RAM-rejected 3B + RAM-rejected 1.5B -> redacted cloud when permitted
        snap_now[0] = RamSnapshot(total_gib=15.69, available_gib=2.50, used_pct=84.0)
        gemini = GeminiAdapter(
            vault=vault,
            redactor=redactor,
            client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_cloud)),
        )
        gw = ModelGateway(
            pep=pep,
            ram_governor=gov,
            local_runtime=local,
            redactor=redactor,
            cloud_adapters={"gemini": gemini},
        )
        res = asyncio.run(
            gw.infer(
                GatewayRequest(
                    messages=(ChatMessage("user", "hello fallback"),),
                    session_id=sess.session_id,
                    route="auto",
                    privacy_mode=PrivacyMode.CLOUD_ALLOWED_REDACTED,
                )
            )
        )
        assert res.route_used == "gemini"
        assert res.text == "cloud fallback ok"
        assert res.fallback_note is not None and "DENIED_INSUFFICIENT_RAM" in res.fallback_note
    finally:
        _cleanup_vault(vault)
