"""FastAPI microservice wrapper for Agentic-Shield / chef."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.crypto_ops import MAX_INPUT_BYTES, MAX_OUTPUT_BYTES
from app.engine import ALLOWED_OPS, MAX_DEPTH, auto_decode, execute_recipe

app = FastAPI(
    title="Agentic-Shield Chef Decoder",
    description="Privacy-preserving, injection-resistant neuro-symbolic payload decoder for agentic SOCs.",
)


class DecodeRequest(BaseModel):
    payload: str = Field(..., min_length=1, max_length=MAX_INPUT_BYTES)
    max_depth: int = Field(default=MAX_DEPTH, ge=1, le=MAX_DEPTH)
    enable_ai_planner: bool = Field(default=True)


class RecipeStep(BaseModel):
    op: str = Field(..., min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)


class RecipeExecuteRequest(BaseModel):
    payload: str = Field(..., min_length=1, max_length=MAX_INPUT_BYTES)
    steps: list[RecipeStep] = Field(..., min_length=1, max_length=MAX_DEPTH)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "agentic-shield-chef",
        "ops_count": len(ALLOWED_OPS),
        "ai_planner_configured": bool(os.getenv("CHEF_LLM_URL", "").strip()),
        "limits": {
            "max_input_bytes": MAX_INPUT_BYTES,
            "max_output_bytes": MAX_OUTPUT_BYTES,
            "max_depth": MAX_DEPTH,
        },
        "taint_policy": "always_untrusted_output",
        "privacy_policy": "zero_egress_layer1_redacted_layer2",
    }


@app.get("/ops")
def list_ops() -> dict[str, Any]:
    return {"ops": sorted(ALLOWED_OPS.keys()), "count": len(ALLOWED_OPS)}


@app.post("/decode")
def decode_payload(req: DecodeRequest) -> dict[str, Any]:
    try:
        return auto_decode(req.payload, max_depth=req.max_depth, enable_ai_planner=req.enable_ai_planner)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"decode_failed:{type(exc).__name__}") from exc


@app.post("/recipe/execute")
def run_recipe(req: RecipeExecuteRequest) -> dict[str, Any]:
    res = execute_recipe(req.payload, [s.model_dump() for s in req.steps])
    if res.get("status") != "ok":
        raise HTTPException(status_code=422, detail=res)
    return res
