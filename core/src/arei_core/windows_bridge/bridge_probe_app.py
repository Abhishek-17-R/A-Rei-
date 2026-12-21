"""Minimal M1.1 FastAPI ASGI probe app for validating the Named Pipe-to-ASGI boundary.

Strictly M1.1 transport validation only — contains no M1.2 PEP, audit, or policy logic.
"""
from __future__ import annotations

from fastapi import FastAPI, Request
from pydantic import BaseModel


class EchoPayload(BaseModel):
    message: str


def create_bridge_probe_app() -> FastAPI:
    """Create a minimal FastAPI app exposing bridge session metadata over ASGI."""
    app = FastAPI(title="A-Rei M1.1 Bridge Probe", version="0.1.0")

    @app.get("/v1/bridge/health")
    async def bridge_health() -> dict[str, str]:
        return {"status": "ok", "milestone": "M1.1"}

    @app.get("/v1/bridge/session")
    async def bridge_session(request: Request) -> dict:
        bridge_ctx = request.scope.get("extensions", {}).get("arei_bridge")
        return {"authenticated": bridge_ctx is not None, "bridge": bridge_ctx}

    @app.post("/v1/bridge/echo")
    async def bridge_echo(payload: EchoPayload, request: Request) -> dict:
        bridge_ctx = request.scope.get("extensions", {}).get("arei_bridge", {})
        return {
            "echo": payload.message,
            "seq": bridge_ctx.get("seq"),
            "client_pid": bridge_ctx.get("client_pid"),
        }

    return app
