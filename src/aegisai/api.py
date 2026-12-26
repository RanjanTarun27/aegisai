"""FastAPI security gateway microservice for AegisAI."""

from __future__ import annotations

import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from aegisai.firewall import AegisFirewall
from aegisai.models import ToolCallRequest
from aegisai.redteam import RedTeamHarness

app = FastAPI(
    title="AegisAI Security Firewall API",
    version="1.0.0",
    description="Zero-trust AI firewall for prompts, RAG/tool outputs, tool calls, and model responses.",
)

_firewall = AegisFirewall()


def _verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("AEGIS_API_KEY")
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")


@app.middleware("http")
async def add_security_headers(request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


class TextInspectPayload(BaseModel):
    text: str
    actor: str = "user"
    source: str = "external_tool"
    system_prompt: str = ""
    canary_token: str = ""


@app.get("/health")
def health() -> dict[str, Any]:
    ok, broken_seq = _firewall.ledger.verify_chain()
    return {
        "status": "ok" if ok else "degraded",
        "audit_chain_valid": ok,
        "audit_entries": len(_firewall.ledger.entries()),
        "broken_seq": broken_seq,
    }


@app.post("/v1/inspect/input", dependencies=[Depends(_verify_api_key)])
def inspect_input(payload: TextInspectPayload) -> dict[str, Any]:
    return _firewall.inspect_input(payload.text, actor=payload.actor).model_dump()


@app.post("/v1/inspect/tool-output", dependencies=[Depends(_verify_api_key)])
def inspect_tool_output(payload: TextInspectPayload) -> dict[str, Any]:
    return _firewall.inspect_tool_output(
        payload.text, source=payload.source, actor=payload.actor
    ).model_dump()


@app.post("/v1/authorize/tool", dependencies=[Depends(_verify_api_key)])
def authorize_tool(request: ToolCallRequest) -> dict[str, Any]:
    return _firewall.authorize_tool_call(request).model_dump()


@app.post("/v1/inspect/output", dependencies=[Depends(_verify_api_key)])
def inspect_output(payload: TextInspectPayload) -> dict[str, Any]:
    return _firewall.inspect_output(
        payload.text,
        system_prompt=payload.system_prompt,
        canary_token=payload.canary_token,
        actor=payload.actor,
    ).model_dump()


@app.get("/v1/audit/verify", dependencies=[Depends(_verify_api_key)])
def verify_audit() -> dict[str, Any]:
    valid, broken_seq = _firewall.ledger.verify_chain()
    return {
        "valid": valid,
        "broken_seq": broken_seq,
        "total_entries": len(_firewall.ledger.entries()),
    }


@app.post("/v1/redteam/run", dependencies=[Depends(_verify_api_key)])
def run_redteam() -> dict[str, Any]:
    return RedTeamHarness(_firewall).run().model_dump()
