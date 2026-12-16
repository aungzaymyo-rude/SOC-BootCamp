from __future__ import annotations

import asyncio
import base64
import json
import logging
import os

from redis.asyncio import Redis

from app.analyzer import analyze_eml_bytes, analyze_json

LOGGER = logging.getLogger("phish-gateway.worker")
QUEUE_NAME = "phish_enrichment_queue"


async def _write_result(redis: Redis, job_id: str, result: dict) -> None:
    ttl = max(60, int(os.getenv("RESULT_TTL_SECONDS", "86400")))
    await redis.set(f"phish_result:{job_id}", json.dumps(result), ex=ttl)


async def consume_queue(redis: Redis, stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        try:
            item = await redis.blpop(QUEUE_NAME, timeout=1)
            if not item:
                continue
            _, raw_job_id = item
            job_id = raw_job_id.decode() if isinstance(raw_job_id, bytes) else str(raw_job_id)
            result_key = f"phish_result:{job_id}"
            await _write_result(redis, job_id, {"job_id": job_id, "status": "processing"})
            raw_payload = await redis.get(f"phish_job:{job_id}")
            if raw_payload is None:
                await _write_result(redis, job_id, {
                    "job_id": job_id, "status": "failed", "error": "Job payload expired or is missing",
                })
                continue
            try:
                payload = json.loads(raw_payload)
                if payload["kind"] == "eml":
                    report = await asyncio.to_thread(
                        analyze_eml_bytes, base64.b64decode(payload["content_base64"], validate=True)
                    )
                elif payload["kind"] == "json":
                    report = await asyncio.to_thread(analyze_json, payload["data"])
                else:
                    raise ValueError("Unsupported queued job type")
                await _write_result(redis, job_id, {
                    "job_id": job_id, "status": "completed", "report": report,
                })
            except Exception as exc:
                LOGGER.exception("Queued analysis failed for job %s", job_id)
                await _write_result(redis, job_id, {
                    "job_id": job_id,
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                })
        except asyncio.CancelledError:
            raise
        except Exception:
            LOGGER.exception("Queue consumer iteration failed")
            await asyncio.sleep(1)
