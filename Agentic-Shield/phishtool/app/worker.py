from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import time
from datetime import datetime, timezone

from redis.asyncio import Redis

from app.analyzer import analyze_eml_bytes, analyze_json

LOGGER = logging.getLogger("phish-gateway.worker")
QUEUE_NAME = "phish_enrichment_queue"
PROCESSING_QUEUE_NAME = "phish_enrichment_processing"
HISTORY_KEY = "phish_job_history"
COMPLETED_COUNTER_KEY = "phish_jobs_completed_total"
FAILED_COUNTER_KEY = "phish_jobs_failed_total"
OBSERVABILITY_MIGRATED_KEY = "phish_observability_migrated"
MAX_HISTORY_JOBS = 5000
OBSERVABILITY_MIGRATION_VERSION = "2"

STEP_TOOLS = {
    "rfc5322_headers_and_mime": ["Python email/email.policy stdlib parser"],
    "dns_domain_intelligence": ["dnspython resolver (MX, TXT, DMARC, DKIM)"],
    "whois_registration_intelligence": ["Python socket WHOIS client (TCP/43)"],
    "url_extraction_and_safe_redirect_checks": [
        "Python html.parser",
        "socket + http.client + ssl (validated HTTP(S) HEAD)",
    ],
    "external_threat_intelligence": ["httpx HTTPS clients (configured reputation providers only)"],
    "deterministic_risk_scoring": ["deterministic Python heuristic rules"],
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _execution_metadata(report: dict, started_at: str, completed_at: str, duration_ms: int) -> dict:
    analysis = report.get("analysis") or {}
    steps = analysis.get("steps") or []
    domains = report.get("domains") or {}
    dns_results = domains.get("dns") or {}
    whois_results = domains.get("whois") or {}
    urls = report.get("urls") or []
    threat_intel = report.get("threat_intelligence") or {}
    return {
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "tools_used": list(dict.fromkeys(
            tool for step in steps for tool in STEP_TOOLS.get(step.get("name"), [])
        )),
        "commands_executed": [],
        "commands_note": "No shell commands or subprocesses were executed; analysis uses in-process libraries and bounded network clients.",
        "network_actions": {
            "dns_domains": {domain: item.get("status", "unknown") for domain, item in dns_results.items()},
            "whois_domains": {domain: item.get("status", "unknown") for domain, item in whois_results.items()},
            "url_candidates": len(urls),
            "url_checks": sum(
                1 for item in urls
                if item.get("resolution_status") not in {"skipped_limit", "skipped_invalid"}
            ),
            "attachments_inspected": len(report.get("attachments") or []),
            "reputation_providers": {
                name: result.get("status", "unknown")
                for name, result in threat_intel.items()
            },
        },
        "steps": [
            {
                **step,
                "tools": STEP_TOOLS.get(step.get("name"), ["deterministic analysis"]),
            }
            for step in steps
        ],
    }


async def _write_result(redis: Redis, job_id: str, result: dict) -> None:
    ttl = max(60, int(os.getenv("RESULT_TTL_SECONDS", "86400")))
    await redis.set(f"phish_result:{job_id}", json.dumps(result), ex=ttl)


async def _recover_processing_jobs(redis: Redis) -> None:
    stale_ids = await redis.lrange(PROCESSING_QUEUE_NAME, 0, -1)
    if not stale_ids:
        return
    recover_ids = []
    for job_id in stale_ids:
        raw_result = await redis.get(f"phish_result:{job_id}")
        try:
            result = json.loads(raw_result) if raw_result else {}
        except json.JSONDecodeError:
            result = {}
        if not isinstance(result, dict):
            result = {}
        if result.get("status") in {"completed", "failed"}:
            continue
        result.update({"job_id": job_id, "status": "queued", "recovered_after_restart": True})
        await _write_result(redis, job_id, result)
        recover_ids.append(job_id)
    await redis.delete(PROCESSING_QUEUE_NAME)
    if recover_ids:
        await redis.lpush(QUEUE_NAME, *reversed(recover_ids))
        LOGGER.warning("Requeued %s interrupted PhishTool job(s)", len(recover_ids))


async def _initialize_observability(redis: Redis) -> None:
    if await redis.get(OBSERVABILITY_MIGRATED_KEY) == OBSERVABILITY_MIGRATION_VERSION:
        return
    completed = 0
    failed = 0
    history: dict[str, float] = {}
    async for result_key in redis.scan_iter(match="phish_result:*", count=500):
        raw_result = await redis.get(result_key)
        if raw_result is None:
            continue
        try:
            result = json.loads(raw_result)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(result, dict):
            continue
        job_id = result_key.removeprefix("phish_result:")
        status = result.get("status")
        if status == "completed":
            completed += 1
        elif status == "failed":
            failed += 1
        timestamp = result.get("submitted_at") or result.get("completed_at") or result.get("started_at")
        score = 0.0
        if timestamp:
            try:
                parsed = datetime.fromisoformat(timestamp)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                score = parsed.timestamp()
            except (TypeError, ValueError, OverflowError):
                pass
        history[job_id] = score

    existing_completed = int(await redis.get(COMPLETED_COUNTER_KEY) or 0)
    existing_failed = int(await redis.get(FAILED_COUNTER_KEY) or 0)
    async with redis.pipeline(transaction=True) as pipeline:
        if history:
            pipeline.zadd(HISTORY_KEY, history)
        pipeline.set(COMPLETED_COUNTER_KEY, max(completed, existing_completed))
        pipeline.set(FAILED_COUNTER_KEY, max(failed, existing_failed))
        pipeline.set(OBSERVABILITY_MIGRATED_KEY, OBSERVABILITY_MIGRATION_VERSION)
        await pipeline.execute()
    retained = await redis.zcard(HISTORY_KEY)
    if retained > MAX_HISTORY_JOBS:
        await redis.zremrangebyrank(HISTORY_KEY, 0, retained - MAX_HISTORY_JOBS - 1)
    LOGGER.info(
        "Initialized queue observability from retained results: completed=%s failed=%s history=%s",
        completed,
        failed,
        len(history),
    )


async def _process_job(redis: Redis, job_id: str) -> None:
    raw_payload = await redis.get(f"phish_job:{job_id}")
    raw_status = await redis.get(f"phish_result:{job_id}")
    try:
        previous = json.loads(raw_status) if raw_status else {}
    except json.JSONDecodeError:
        previous = {}
    if not isinstance(previous, dict):
        previous = {}
    if previous.get("status") in {"completed", "failed"}:
        await redis.lrem(PROCESSING_QUEUE_NAME, 1, job_id)
        return

    started_at = _utcnow()
    started_clock = time.perf_counter()
    submitted_at = previous.get("submitted_at")
    queue_wait_ms = None
    if submitted_at:
        try:
            submitted = datetime.fromisoformat(submitted_at)
            queue_wait_ms = max(0, int((datetime.now(timezone.utc) - submitted).total_seconds() * 1000))
        except ValueError:
            queue_wait_ms = None
    processing = {
        **previous,
        "job_id": job_id,
        "status": "processing",
        "started_at": started_at,
        "queue_wait_ms": queue_wait_ms,
    }
    await _write_result(redis, job_id, processing)

    terminal_written = False
    try:
        if raw_payload is None:
            raise ValueError("Job payload expired or is missing")
        payload = json.loads(raw_payload)
        if payload["kind"] == "eml":
            report = await asyncio.to_thread(
                analyze_eml_bytes, base64.b64decode(payload["content_base64"], validate=True)
            )
        elif payload["kind"] == "json":
            report = await asyncio.to_thread(analyze_json, payload["data"])
        else:
            raise ValueError("Unsupported queued job type")
        completed_at = _utcnow()
        duration_ms = max(0, int((time.perf_counter() - started_clock) * 1000))
        result = {
            **processing,
            "status": "completed",
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "report": report,
            "execution": _execution_metadata(report, started_at, completed_at, duration_ms),
        }
        await _write_result(redis, job_id, result)
        await redis.incr(COMPLETED_COUNTER_KEY)
        terminal_written = True
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        LOGGER.exception("Queued analysis failed for job %s", job_id)
        completed_at = _utcnow()
        duration_ms = max(0, int((time.perf_counter() - started_clock) * 1000))
        failed = {
            **processing,
            "status": "failed",
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "error": f"{type(exc).__name__}: {str(exc)[:300]}",
            "execution": {
                "started_at": started_at,
                "completed_at": completed_at,
                "duration_ms": duration_ms,
                "tools_used": [],
                "commands_executed": [],
                "commands_note": "No shell commands or subprocesses were executed.",
                "steps": [],
            },
        }
        await _write_result(redis, job_id, failed)
        await redis.incr(FAILED_COUNTER_KEY)
        terminal_written = True
    finally:
        if terminal_written:
            await redis.lrem(PROCESSING_QUEUE_NAME, 1, job_id)


async def consume_queue(redis: Redis, stop_event: asyncio.Event) -> None:
    await _initialize_observability(redis)
    await _recover_processing_jobs(redis)
    while not stop_event.is_set():
        try:
            raw_job_id = await redis.execute_command(
                "BLMOVE",
                QUEUE_NAME,
                PROCESSING_QUEUE_NAME,
                "LEFT",
                "RIGHT",
                1,
            )
            if not raw_job_id:
                continue
            job_id = raw_job_id.decode() if isinstance(raw_job_id, bytes) else str(raw_job_id)
            await _process_job(redis, job_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            LOGGER.exception("Queue consumer iteration failed")
            await asyncio.sleep(1)
