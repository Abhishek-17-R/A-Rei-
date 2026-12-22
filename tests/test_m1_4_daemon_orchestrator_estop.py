"""M1.4 tests: areid Daemon, Orchestrator state machine, Pipe session revocation, and 6-stage E-Stop."""
from __future__ import annotations

import asyncio
import json
import secrets
from pathlib import Path

import httpx
import pytest

from arei_core.models import (
    ChatMessage,
    GatewayRequest,
    GeminiAdapter,
    PrivacyMode,
    RamGovernor,
    RamSnapshot,
)
from arei_core.runtime import (
    AreidDaemon,
    CoreRuntime,
    CoreRuntimeConfig,
    EstopPhase,
    TaskPhase,
)
from arei_core.security import StepUpAuthenticator, SystemSecurityState
from arei_core.windows_bridge import (
    HelloReadinessState,
    HelloStatus,
    NamedPipeASGITransportClient,
    VerificationOutcome,
    get_owner_sid_string,
)


def _cleanup_vault(rt: CoreRuntime) -> None:
    for k in rt.vault.list_keys():
        rt.vault.delete_secret(k)


def _unique_pipe() -> str:
    return rf"\\.\pipe\arei-test-m14-{get_owner_sid_string()}-{secrets.token_hex(6)}"


def test_areid_named_pipe_onboarding_provider_r4_gate_and_chat(tmp_path: Path) -> None:
    vault_prefix = f"A-Rei-Test-M14-{secrets.token_hex(4)}:"
    pipe_name = _unique_pipe()
    bootstrap = secrets.token_bytes(32)

    async def _fake_step_up(_reason: str):
        return VerificationOutcome.VERIFIED_HELLO, HelloStatus(
            api_available=True,
            owner_enrolled=True,
            readiness=HelloReadinessState.ENROLLED_AND_AVAILABLE,
            fallback_available=True,
            raw_availability="AVAILABLE",
        )

    def _mock_gemini(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": "A-Rei daemon response ok"}]}}],
                "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 5, "totalTokenCount": 12},
            },
        )

    rt = CoreRuntime(
        config=CoreRuntimeConfig(data_dir=tmp_path / "data", vault_prefix=vault_prefix),
        ram_governor=RamGovernor(mem_probe_fn=lambda: RamSnapshot(15.69, 2.0, 87.2)),
        step_up_auth=StepUpAuthenticator(_fake_step_up),
    )
    rt.gemini = GeminiAdapter(
        vault=rt.vault,
        redactor=rt.redactor,
        client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_mock_gemini)),
    )
    daemon = AreidDaemon(runtime=rt, pipe_name=pipe_name, bootstrap_secret=bootstrap)
    daemon.start()
    client = NamedPipeASGITransportClient(pipe_name, bootstrap)
    try:
        client.connect()

        # 1. Health reports onboarding incomplete; chat blocked fail-closed (428)
        h = json.loads(client.request("GET", "/v1/health").body)
        assert h["onboarding_complete"] is False
        assert client.request("POST", "/v1/chat", headers={"content-type": "application/json"}, body=json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode()).status_code == 428

        # 2. Complete Recovery Key onboarding over authenticated pipe
        begin = json.loads(client.request("POST", "/v1/onboarding/recovery/begin").body)
        mrk = begin["recovery_key_one_time"]
        comp = client.request(
            "POST",
            "/v1/onboarding/recovery/complete",
            headers={"content-type": "application/json"},
            body=json.dumps({"reentered_recovery_key": mrk, "offline_acknowledged": True}).encode(),
        )
        assert comp.status_code == 200 and json.loads(comp.body)["verified_complete"] is True

        # 3. Setting provider API key hits R4 PEP gate -> requires challenge + Tier 3 step-up
        r4_res = client.request(
            "POST",
            "/v1/providers/key",
            headers={"content-type": "application/json"},
            body=json.dumps({"provider_id": "gemini", "api_key": "AIzaSyDaemonTestKey1234567890"}).encode(),
        )
        assert r4_res.status_code == 403
        chg_id = json.loads(r4_res.body)["detail"]["challenge_id"]

        step = json.loads(
            client.request(
                "POST",
                "/v1/auth/step-up",
                headers={"content-type": "application/json"},
                body=json.dumps({"reason": "Store Gemini API key"}).encode(),
            ).body
        )
        assert step["verified"] is True

        dec = client.request(
            "POST",
            f"/v1/approvals/{chg_id}/decide",
            headers={"content-type": "application/json"},
            body=json.dumps({"approve": True, "step_up_verified": True}).encode(),
        )
        assert dec.status_code == 200

        r4_ok = client.request(
            "POST",
            "/v1/providers/key",
            headers={"content-type": "application/json"},
            body=json.dumps(
                {
                    "provider_id": "gemini",
                    "api_key": "AIzaSyDaemonTestKey1234567890",
                    "confirmation_id": chg_id,
                    "step_up_verified": True,
                }
            ).encode(),
        )
        assert r4_ok.status_code == 200
        assert json.loads(client.request("GET", "/v1/providers/status").body)["gemini_configured"] is True

        # 4. Run orchestrated chat through D-07E state machine
        chat_resp = json.loads(
            client.request(
                "POST",
                "/v1/chat",
                headers={"content-type": "application/json"},
                body=json.dumps(
                    {
                        "messages": [{"role": "user", "content": "Status check"}],
                        "route": "gemini",
                        "privacy_mode": "CLOUD_ALLOWED_REDACTED",
                    }
                ).encode(),
            ).body
        )
        assert chat_resp["phase"] == "completed"
        assert chat_resp["phase_history"] == [
            "received",
            "understood",
            "planning",
            "permission_check",
            "executing",
            "verifying",
            "completed",
        ]
        assert chat_resp["result"]["text"] == "A-Rei daemon response ok"

        # 5. Audit chain verifies intact over pipe
        ver = json.loads(client.request("POST", "/v1/audit/verify").body)
        assert ver["valid"] is True and ver["verified_events"] >= 3
    finally:
        client.close()
        daemon.stop()
        _cleanup_vault(rt)


def test_estop_mid_inference_state_separation_pipe_revocation_and_resume(tmp_path: Path) -> None:
    vault_prefix = f"A-Rei-Test-M14-EStop-{secrets.token_hex(4)}:"
    pipe_name = _unique_pipe()
    bootstrap = secrets.token_bytes(32)

    async def _slow_gemini(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5.0)
        return httpx.Response(200, json={})

    rt = CoreRuntime(
        config=CoreRuntimeConfig(data_dir=tmp_path / "data", vault_prefix=vault_prefix),
        ram_governor=RamGovernor(mem_probe_fn=lambda: RamSnapshot(15.69, 4.1, 73.8)),
    )
    info = rt.recovery.begin_onboarding()
    rt.recovery.complete_onboarding(
        reentered_recovery_key=str(info["recovery_key_one_time"]),
        offline_acknowledged=True,
    )
    rt._wire_unlocked_services()
    rt.vault.set_secret("provider-gemini-api-key", b"AIzaSyEStopSlowKey1234567890")
    rt.gemini = GeminiAdapter(
        vault=rt.vault,
        redactor=rt.redactor,
        client_factory=lambda: httpx.AsyncClient(transport=httpx.AsyncMockTransport(_slow_gemini) if hasattr(httpx, "AsyncMockTransport") else httpx.MockTransport(lambda _r: httpx.Response(200, json={}))),
    )

    daemon = AreidDaemon(runtime=rt, pipe_name=pipe_name, bootstrap_secret=bootstrap)
    daemon.start()
    client = NamedPipeASGITransportClient(pipe_name, bootstrap)
    try:
        client.connect()
        assert client.request("GET", "/v1/health").status_code == 200

        assert rt.orchestrator is not None and rt.estop is not None and rt.pep is not None
        # Add a queued task + an in-flight local task + an in-flight external task
        _queued = rt.orchestrator.create_queued_task(goal="queued step", route="local")
        in_flight_ext = rt.orchestrator.create_queued_task(
            goal="external call", route="gemini", external_network=True
        )
        in_flight_ext.transition(TaskPhase.EXECUTING)
        in_flight_ext.external_in_flight = True

        async def _exercise_halt() -> None:
            async def _hanging_local() -> None:
                await rt.orchestrator.run_chat(
                    GatewayRequest(
                        messages=(ChatMessage("user", "slow task"),),
                        route="local",
                        local_model_id="qwen2.5-1.5b-q4_k_m",
                    )
                )

            # Monkeypatch gateway.infer briefly to wait cleanly until cancelled by E-Stop
            orig_infer = rt.gateway.infer

            async def _blocking_infer(_req):
                await asyncio.sleep(5.0)
                return None

            rt.gateway.infer = _blocking_infer  # type: ignore[method-assign]
            active_coro = asyncio.create_task(_hanging_local())
            await asyncio.sleep(0.05)

            # Trigger immediate T=0ms halt while active task is in EXECUTING
            immediate = rt.estop.trigger_immediate(reason="Test hotkey halt", during_r3_r4=True)
            assert immediate["system_state"] == SystemSecurityState.EMERGENCY_HALTED.value
            assert immediate["estop_phase"] == EstopPhase.CANCELLATION_REQUESTED.value
            assert immediate["cancellation_requested"] is True
            assert immediate["confirmed_stopped"] is False

            with pytest.raises(asyncio.CancelledError):
                await active_coro

            reconciled = await rt.estop.finalize(grace_timeout_s=1.0)
            assert reconciled["estop_phase"] == EstopPhase.CONFIRMED_STOPPED.value
            assert reconciled["confirmed_stopped"] is True
            rep = reconciled["reconciliation"]
            assert len(rep["cancelled_before_start"]) == 1
            assert len(rep["safely_stopped_or_rolled_back"]) == 1
            assert len(rep["needs_review"]) == 1
            rt.gateway.infer = orig_infer  # type: ignore[method-assign]

        asyncio.run(_exercise_halt())

        # Existing Named Pipe session MUST fail closed as revoked immediately after E-Stop!
        revoked_frame = client.send_raw_frame(client.build_signed_request("GET", "/v1/health"))
        assert revoked_frame["type"] == "error" and revoked_frame["error_code"] == "SessionExpiredError"

        # Enforce D-05 Resume Rule: Tier 2 alone rejected for R3/R4 halt; Tier 3 step-up succeeds
        with pytest.raises(Exception):
            rt.estop.resume(owner_confirmed_ui=True, step_up_verified=False)

        resumed = rt.estop.resume(owner_confirmed_ui=True, step_up_verified=True, run_integrity_check=True)
        assert resumed["system_state"] == SystemSecurityState.NORMAL.value
        assert resumed["estop_phase"] == EstopPhase.IDLE.value
    finally:
        client.close()
        daemon.stop()
        _cleanup_vault(rt)
