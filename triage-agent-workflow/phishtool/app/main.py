from __future__ import annotations

import base64
import asyncio
import hmac
import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from redis.asyncio import Redis
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.concurrency import run_in_threadpool

from app.analyzer import MAX_EML_BYTES, MAX_JSON_BYTES, analyze_eml_bytes, analyze_json
from app.port_forward import start_port_forwarders, stop_port_forwarders
from app.worker import (
    COMPLETED_COUNTER_KEY,
    FAILED_COUNTER_KEY,
    HISTORY_KEY,
    MAX_HISTORY_JOBS,
    PROCESSING_QUEUE_NAME,
    QUEUE_NAME,
    consume_queue,
)

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")


@asynccontextmanager
async def lifespan(app: FastAPI):
    redis = Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=3, socket_timeout=5)
    await redis.ping()
    stop_event = asyncio.Event()
    proxy_servers = (
        await start_port_forwarders()
        if os.getenv("ENABLE_PORT_FORWARDERS", "false").lower() == "true"
        else []
    )
    worker_task = asyncio.create_task(consume_queue(redis, stop_event))
    app.state.redis = redis
    app.state.worker_task = worker_task
    app.state.stop_event = stop_event
    app.state.proxy_servers = proxy_servers
    try:
        yield
    finally:
        stop_event.set()
        await stop_port_forwarders(proxy_servers)
        worker_task.cancel()
        try:
            await worker_task
        except asyncio.CancelledError:
            pass
        await redis.aclose()


app = FastAPI(title="Deterministic Phish Gateway", version="1.0.0", lifespan=lifespan)

_ADD_HISTORY_SCRIPT = """
redis.call('ZADD', KEYS[1], ARGV[1], ARGV[2])
local count = redis.call('ZCARD', KEYS[1])
local limit = tonumber(ARGV[3])
if count > limit then
    redis.call('ZREMRANGEBYRANK', KEYS[1], 0, count - limit - 1)
end
return count
"""


async def _authorize(request: Request) -> None:
    configured = os.getenv("PHISH_GATEWAY_API_KEY", "")
    if not configured:
        return
    supplied = request.headers.get("authorization", "")
    if not supplied.lower().startswith("bearer ") or not hmac.compare_digest(supplied[7:], configured):
        raise HTTPException(status_code=401, detail="A valid Bearer token is required")


async def _read_json(request: Request) -> dict[str, Any]:
    length = request.headers.get("content-length")
    if length:
        try:
            if int(length) > MAX_JSON_BYTES:
                raise HTTPException(status_code=413, detail=f"JSON payload exceeds {MAX_JSON_BYTES} byte limit")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc
    try:
        chunks = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_JSON_BYTES:
                raise HTTPException(status_code=413, detail=f"JSON payload exceeds {MAX_JSON_BYTES} byte limit")
            chunks.append(chunk)
        data = json.loads(b"".join(chunks))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Request body must be valid JSON") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="JSON request body must be an object")
    return data


async def _read_upload(file: UploadFile) -> bytes:
    if file.filename and not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=415, detail="Upload must use an .eml filename")
    content = await file.read(MAX_EML_BYTES + 1)
    if len(content) > MAX_EML_BYTES:
        raise HTTPException(status_code=413, detail=f"EML exceeds {MAX_EML_BYTES} byte limit")
    if not content:
        raise HTTPException(status_code=400, detail="EML upload is empty")
    return content


def _validate_json_limits(data: dict[str, Any]) -> None:
    if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > MAX_JSON_BYTES:
        raise HTTPException(status_code=413, detail=f"JSON payload exceeds {MAX_JSON_BYTES} byte limit")


@app.get("/health")
async def health(request: Request):
    try:
        await request.app.state.redis.ping()
        return {"status": "ok", "redis": "ok"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Redis unavailable: {type(exc).__name__}") from exc


@app.post("/analyze/eml")
async def analyze_eml(request: Request, file: UploadFile = File(...)):
    await _authorize(request)
    content = await _read_upload(file)
    try:
        return await run_in_threadpool(analyze_eml_bytes, content)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/analyze/json")
async def analyze_email_json(request: Request):
    await _authorize(request)
    data = await _read_json(request)
    _validate_json_limits(data)
    try:
        return await run_in_threadpool(analyze_json, data)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/queue/submit", status_code=202)
async def queue_submit(request: Request):
    await _authorize(request)
    content_type = request.headers.get("content-type", "").lower()
    if content_type.startswith("multipart/form-data"):
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) > MAX_EML_BYTES + 128 * 1024:
                    raise HTTPException(status_code=413, detail="Multipart request exceeds upload size limit")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc
        form = await request.form(max_files=1, max_fields=4)
        upload = form.get("file")
        if not isinstance(upload, StarletteUploadFile):
            raise HTTPException(status_code=422, detail="Multipart request requires a file field")
        content = await _read_upload(upload)
        payload = {"kind": "eml", "content_base64": base64.b64encode(content).decode("ascii")}
    elif content_type.startswith("application/json"):
        data = await _read_json(request)
        _validate_json_limits(data)
        if "eml_base64" in data:
            try:
                raw = base64.b64decode(data["eml_base64"], validate=True)
            except (ValueError, TypeError) as exc:
                raise HTTPException(status_code=422, detail="eml_base64 must be valid base64") from exc
            if not raw or len(raw) > MAX_EML_BYTES:
                raise HTTPException(status_code=413, detail="Encoded EML is empty or exceeds size limit")
            payload = {"kind": "eml", "content_base64": base64.b64encode(raw).decode("ascii")}
        else:
            payload = {"kind": "json", "data": data}
    else:
        raise HTTPException(status_code=415, detail="Use multipart/form-data or application/json")

    job_id = str(uuid.uuid4())
    submitted_at = datetime.now(timezone.utc).isoformat()
    submitted_epoch = time.time()
    redis: Redis = request.app.state.redis
    ttl = max(60, int(os.getenv("RESULT_TTL_SECONDS", "86400")))
    kind = payload["kind"]
    try:
        async with redis.pipeline(transaction=True) as pipeline:
            pipeline.set(f"phish_job:{job_id}", json.dumps(payload), ex=ttl)
            pipeline.set(
                f"phish_result:{job_id}",
                json.dumps({
                    "job_id": job_id,
                    "status": "queued",
                    "kind": kind,
                    "submitted_at": submitted_at,
                    "submitted_via": "http",
                }),
                ex=ttl,
            )
            pipeline.eval(_ADD_HISTORY_SCRIPT, 1, HISTORY_KEY, submitted_epoch, job_id, MAX_HISTORY_JOBS)
            pipeline.rpush(QUEUE_NAME, job_id)
            await pipeline.execute()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Unable to enqueue job: {type(exc).__name__}") from exc
    return {
        "job_id": job_id,
        "status": "queued",
        "submitted_at": submitted_at,
        "kind": kind,
        "result_key": f"phish_result:{job_id}",
    }


@app.get("/queue/result/{job_id}")
async def queue_result(job_id: str, request: Request):
    await _authorize(request)
    try:
        uuid.UUID(job_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="job_id must be a UUID") from exc
    result = await request.app.state.redis.get(f"phish_result:{job_id}")
    if result is None:
        raise HTTPException(status_code=404, detail="Unknown or expired job_id")
    try:
        data = json.loads(result)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="Stored result is invalid") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=500, detail="Stored result is invalid")
    return JSONResponse(content=data)


@app.get("/queue/stats")
async def queue_stats(request: Request):
    await _authorize(request)
    redis: Redis = request.app.state.redis
    async with redis.pipeline(transaction=False) as pipeline:
        pipeline.llen(QUEUE_NAME)
        pipeline.llen(PROCESSING_QUEUE_NAME)
        pipeline.get(COMPLETED_COUNTER_KEY)
        pipeline.get(FAILED_COUNTER_KEY)
        pipeline.zcard(HISTORY_KEY)
        queued, processing, completed, failed, retained = await pipeline.execute()
    completed = int(completed or 0)
    failed = int(failed or 0)
    worker_task = request.app.state.worker_task
    return {
        "queued": int(queued),
        "processing": int(processing),
        "processed_total": completed + failed,
        "completed_total": completed,
        "failed_total": failed,
        "history_retained": int(retained),
        "history_limit": MAX_HISTORY_JOBS,
        "worker_status": "running" if not worker_task.done() else "stopped",
        "result_ttl_seconds": max(60, int(os.getenv("RESULT_TTL_SECONDS", "86400"))),
    }


@app.get("/queue/history")
async def queue_history(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100),
):
    await _authorize(request)
    redis: Redis = request.app.state.redis
    job_ids = await redis.zrevrange(HISTORY_KEY, 0, limit - 1)
    if not job_ids:
        return {"total": 0, "jobs": []}
    raw_results = await redis.mget([f"phish_result:{job_id}" for job_id in job_ids])
    jobs = []
    for job_id, raw_result in zip(job_ids, raw_results):
        if raw_result is None:
            jobs.append({"job_id": job_id, "status": "expired"})
            continue
        try:
            result = json.loads(raw_result)
        except json.JSONDecodeError:
            jobs.append({"job_id": job_id, "status": "invalid_result"})
            continue
        if not isinstance(result, dict):
            jobs.append({"job_id": job_id, "status": "invalid_result"})
            continue
        report = result.get("report") or {}
        risk = report.get("risk") or {}
        jobs.append({
            "job_id": job_id,
            "kind": result.get("kind"),
            "status": result.get("status"),
            "submitted_at": result.get("submitted_at"),
            "started_at": result.get("started_at"),
            "completed_at": result.get("completed_at"),
            "queue_wait_ms": result.get("queue_wait_ms"),
            "duration_ms": result.get("duration_ms"),
            "recovered_after_restart": bool(result.get("recovered_after_restart", False)),
            "error": result.get("error"),
            "report_summary": {
                "analysis_status": (report.get("analysis") or {}).get("status"),
                "risk_score": risk.get("score"),
                "severity": risk.get("severity"),
                "triggered_rules": risk.get("triggered_rules", []),
                "attachment_count": len(report.get("attachments") or []),
                "url_count": len(report.get("urls") or []),
            } if report else None,
            "execution": result.get("execution"),
        })
    return {"total": len(jobs), "jobs": jobs}


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTML


HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0a111c">
<title>Phish Gateway | Security Operations</title>
<style>
:root{color-scheme:dark;--bg:#0a111c;--surface:#101a28;--surface-raised:#142131;--surface-soft:#0d1724;--line:#263648;--line-strong:#35495f;--text:#edf4fb;--muted:#94a6b8;--faint:#6f8296;--cyan:#5eead4;--blue:#8ab4ff;--green:#61d6a5;--amber:#f4c66b;--red:#ff7f87;--radius:14px;--shadow:0 20px 60px #0003}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:90px}body{margin:0;min-width:320px;background:radial-gradient(ellipse at 82% -15%,#173047 0,transparent 35%),var(--bg);color:var(--text);font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
button,input{font:inherit}button{border:1px solid transparent;border-radius:9px;padding:10px 14px;background:var(--cyan);color:#06241f;font-weight:750;cursor:pointer;transition:filter .15s,transform .15s,border-color .15s}button:hover:not(:disabled){filter:brightness(1.08);transform:translateY(-1px)}button:focus-visible,input:focus-visible,a:focus-visible,.dropzone:focus-within{outline:2px solid var(--cyan);outline-offset:3px}button:disabled{opacity:.55;cursor:wait;transform:none}.button-secondary{background:#1b2b3c;border-color:var(--line-strong);color:var(--text)}.button-quiet{background:transparent;border-color:var(--line);color:var(--text)}.button-small{padding:7px 10px;font-size:12px}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
.app-shell{min-height:100vh}.topbar{height:68px;position:sticky;top:0;z-index:10;display:flex;align-items:center;justify-content:space-between;gap:20px;padding:0 clamp(16px,4vw,56px);background:#0a111ce8;border-bottom:1px solid var(--line);backdrop-filter:blur(16px)}
.brand{display:flex;align-items:center;gap:12px;min-width:0}.brand-mark{width:36px;height:36px;display:grid;place-items:center;border:1px solid #3c726d;border-radius:10px;background:#12312f;color:var(--cyan);font-size:12px;font-weight:900;letter-spacing:.04em}.brand-name{font-weight:780;letter-spacing:.01em}.brand-sub{display:block;color:var(--muted);font-size:11px}.top-actions{display:flex;align-items:center;gap:10px}.service-state,.badge{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);border-radius:999px;padding:5px 10px;color:var(--muted);font-size:11px;font-weight:750;letter-spacing:.04em}.dot{width:7px;height:7px;border-radius:50%;background:var(--faint)}.service-state.ok .dot{background:var(--green);box-shadow:0 0 10px #61d6a577}.service-state.error .dot{background:var(--red)}
.main{width:min(1500px,100%);margin:0 auto;padding:30px clamp(16px,4vw,56px) 56px}.page-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;margin:12px 0 24px}.eyebrow{color:var(--cyan);font-size:10px;font-weight:850;letter-spacing:.15em;text-transform:uppercase}.page-heading h1{margin:5px 0 6px;font-size:clamp(25px,3vw,34px);line-height:1.15;letter-spacing:-.035em}.page-heading p{max-width:720px;margin:0;color:var(--muted)}.heading-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.section-label{display:flex;align-items:center;justify-content:space-between;gap:14px;margin:28px 0 12px}.section-label h2{margin:0;font-size:15px;letter-spacing:-.01em}.section-label p{margin:3px 0 0;color:var(--muted);font-size:12px}.section-anchor{scroll-margin-top:90px}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.metric{position:relative;overflow:hidden;padding:17px 18px;border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(145deg,#132233,#101a28 75%);box-shadow:var(--shadow)}.metric:after{content:"";position:absolute;right:-26px;top:-35px;width:95px;height:95px;border:1px solid #5eead41c;border-radius:50%;box-shadow:0 0 0 14px #5eead409,0 0 0 29px #5eead405}.metric-label{color:var(--muted);font-size:11px;font-weight:700;letter-spacing:.07em;text-transform:uppercase}.metric-value{display:block;margin:7px 0 2px;font-size:29px;font-weight:780;line-height:1.05;font-variant-numeric:tabular-nums}.metric-note{color:var(--faint);font-size:11px}.metric.processing .metric-value{color:var(--blue)}.metric.completed .metric-value{color:var(--green)}.metric.failed .metric-value{color:var(--red)}
.layout{display:grid;grid-template-columns:minmax(310px,.82fr) minmax(0,1.55fr);gap:16px;align-items:start}.panel{min-width:0;border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(155deg,#121f2e,#101a28 70%);box-shadow:var(--shadow)}.panel-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:17px 18px 13px;border-bottom:1px solid var(--line)}.panel-head h2,.panel-head h3{margin:0;font-size:14px}.panel-head p{margin:4px 0 0;color:var(--muted);font-size:12px}.panel-body{padding:17px 18px}.dropzone{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:190px;padding:24px;border:1px dashed #49637a;border-radius:12px;background:linear-gradient(145deg,#102033,#0d1825);text-align:center;cursor:pointer;transition:border-color .15s,background .15s}.dropzone.drag{border-color:var(--cyan);background:#102d32}.upload-icon{display:grid;place-items:center;width:42px;height:42px;margin-bottom:12px;border:1px solid #31605c;border-radius:12px;background:#12312f;color:var(--cyan);font-size:19px}.dropzone strong{font-size:14px}.dropzone span{margin-top:5px;color:var(--muted);font-size:12px}.file-name{max-width:100%;overflow:hidden;margin-top:12px;color:var(--cyan);font-size:12px;text-overflow:ellipsis;white-space:nowrap}.file-input{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none}
.form-row{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:13px 0;color:var(--muted);font-size:12px}.auth-input,.filter-input{min-width:0;border:1px solid var(--line);border-radius:8px;background:var(--surface-soft);color:var(--text);padding:9px 11px}.auth-input{width:min(240px,58%)}.action-row{display:flex;gap:8px;flex-wrap:wrap}.action-row button{flex:1}.inline-note{margin:12px 0 0;color:var(--faint);font-size:11px}.notice{display:none;margin:12px 0 0;padding:10px 12px;border:1px solid var(--line);border-radius:9px;background:var(--surface-soft);color:var(--muted);font-size:12px}.notice.visible{display:block}.notice.error{border-color:#713b43;background:#2c1820;color:#ffb1b5}.notice.success{border-color:#285849;background:#10251f;color:#a6f0ce}
.queue-toolbar{display:flex;align-items:center;gap:8px}.filter-input{width:200px;padding:8px 10px;font-size:12px}.table-wrap{overflow:auto}.job-table{width:100%;border-collapse:collapse;white-space:nowrap}.job-table th{padding:10px 12px;border-bottom:1px solid var(--line);color:var(--faint);font-size:10px;font-weight:800;letter-spacing:.09em;text-align:left;text-transform:uppercase}.job-table td{padding:12px;border-bottom:1px solid #203044;color:#cbd6e2;font-size:12px}.job-table tr:last-child td{border-bottom:0}.job-table tbody tr{transition:background .12s}.job-table tbody tr:hover{background:#ffffff07}.job-table tbody tr.selected{background:#5eead40c}.job-id{max-width:190px;overflow:hidden;color:var(--text);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;text-overflow:ellipsis}.job-type{color:var(--muted);text-transform:uppercase}.badge{padding:4px 8px;font-size:9px}.badge.queued{border-color:#665730;background:#352d1d;color:#f3d48a}.badge.processing{border-color:#39587a;background:#1a2e45;color:#a9caff}.badge.completed{border-color:#285849;background:#10251f;color:#8ce4ba}.badge.failed,.badge.risk-high{border-color:#713b43;background:#2c1820;color:#ff9da4}.badge.risk-med{border-color:#665730;background:#352d1d;color:#f3d48a}.badge.risk-low{border-color:#285849;background:#10251f;color:#8ce4ba}.badge.expired,.badge.unknown{background:#202b39;color:#9eacba}.risk-high{color:#ff8c91;font-weight:750}.risk-med{color:#f2ca73;font-weight:750}.risk-low{color:#73d9a8;font-weight:750}.empty{padding:30px 18px;color:var(--muted);font-size:12px;text-align:center}.table-footer{display:flex;justify-content:space-between;gap:10px;padding:11px 14px;border-top:1px solid var(--line);color:var(--faint);font-size:11px}
.detail-panel{margin-top:16px}.detail-placeholder{padding:28px;color:var(--muted);text-align:center}.detail-title{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.detail-title h3{margin:0;max-width:80%;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}.detail-meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin:15px 0}.meta-cell{padding:10px;border:1px solid var(--line);border-radius:9px;background:var(--surface-soft)}.meta-cell span{display:block;color:var(--faint);font-size:10px;text-transform:uppercase}.meta-cell strong{display:block;margin-top:4px;overflow-wrap:anywhere;font-size:12px;font-variant-numeric:tabular-nums}.risk-summary{display:flex;align-items:center;gap:13px;margin:13px 0;padding:13px;border:1px solid #594d30;border-radius:10px;background:#282315}.risk-score{font-size:25px;font-weight:850;line-height:1}.risk-caption{color:var(--muted);font-size:11px}.rule-list{display:flex;gap:6px;flex-wrap:wrap;margin-top:7px}.rule-chip{padding:4px 7px;border:1px solid #5f4b27;border-radius:6px;background:#352b19;color:#f5d992;font-size:10px}.step-list{display:grid;gap:8px;margin:12px 0}.step{display:grid;grid-template-columns:minmax(150px,1fr) auto auto;align-items:center;gap:10px;padding:10px;border:1px solid var(--line);border-radius:9px;background:var(--surface-soft)}.step-name{font-size:11px;font-weight:700}.step-tool{margin-top:2px;color:var(--muted);font-size:10px;overflow-wrap:anywhere}.step-time{color:var(--muted);font-size:10px;font-variant-numeric:tabular-nums}.step-status{color:var(--green);font-size:10px;font-weight:750;text-transform:uppercase}.step-status.error,.step-status.partial{color:var(--amber)}
details.json-details{margin-top:12px;border:1px solid var(--line);border-radius:9px;background:#0c1622}details.json-details summary{padding:11px 13px;color:var(--blue);font-size:12px;font-weight:700;cursor:pointer}pre{max-height:540px;overflow:auto;margin:0;padding:14px;border-top:1px solid var(--line);background:#09121d;color:#c7d5e4;font:11px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.report-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.report-card{padding:14px;border:1px solid var(--line);border-radius:11px;background:var(--surface-soft)}.report-card h3{margin:0 0 9px;font-size:12px}.report-card pre{max-height:320px;padding:0;border:0;background:none}
.footer{margin-top:30px;padding:16px 0;border-top:1px solid var(--line);color:var(--faint);font-size:11px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
@media(max-width:1050px){.layout{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){.topbar{height:auto;min-height:62px;padding:10px 15px}.brand-sub{display:none}.top-actions{gap:6px}.service-state{font-size:9px;padding:5px 7px}.main{padding-top:20px}.page-heading{align-items:flex-start;flex-direction:column}.heading-actions{width:100%}.metrics{gap:8px}.metric{padding:13px}.metric-value{font-size:24px}.metric-note{font-size:10px}.panel-head{padding:14px;flex-direction:column}.panel-body{padding:14px}.queue-toolbar{width:100%;justify-content:space-between}.filter-input{width:140px}.detail-meta{grid-template-columns:repeat(2,minmax(0,1fr))}.step{grid-template-columns:1fr auto}.step-time{grid-column:1}.step-status{grid-column:2;grid-row:1}.report-grid{grid-template-columns:1fr}.table-footer{flex-direction:column}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important}}
</style>
</head>
<body>
<div class="app-shell">
  <header class="topbar">
    <div class="brand"><div class="brand-mark" aria-hidden="true">PG</div><div><span class="brand-name">Phish Gateway</span><span class="brand-sub">Deterministic email threat analysis</span></div></div>
    <div class="top-actions"><span id="serviceState" class="service-state"><i class="dot"></i><span>Checking gateway</span></span><a class="button button-quiet button-small" href="/docs">API docs</a></div>
  </header>
  <main class="main">
    <div class="page-heading">
      <div><div class="eyebrow">Security operations · enrichment appliance</div><h1>Email threat workbench</h1><p>Submit an email for immediate analysis or queue it for the deterministic worker. Review risk, evidence, processing stages, and queue history from one workspace.</p></div>
      <div class="heading-actions"><button class="button-secondary button-small" id="refreshQueue" type="button">↻ &nbsp;Refresh queue</button><span class="badge" id="lastUpdated">Not refreshed</span></div>
    </div>

    <section class="metrics" aria-label="Queue overview">
      <article class="metric"><div class="metric-label">Waiting in queue</div><strong class="metric-value" id="statQueued">—</strong><div class="metric-note">Ready to be analyzed</div></article>
      <article class="metric processing"><div class="metric-label">Processing</div><strong class="metric-value" id="statProcessing">—</strong><div class="metric-note" id="workerNote">Worker status unavailable</div></article>
      <article class="metric completed"><div class="metric-label">Completed</div><strong class="metric-value" id="statCompleted">—</strong><div class="metric-note">Successful analyses</div></article>
      <article class="metric failed"><div class="metric-label">Failed</div><strong class="metric-value" id="statFailed">—</strong><div class="metric-note">Jobs needing investigation</div></article>
    </section>

    <div class="section-label section-anchor" id="submit-section"><div><h2>Submit for analysis</h2><p>EML files up to 10 MiB. Choose sync analysis or asynchronous queue processing.</p></div></div>
    <section class="layout">
      <article class="panel">
        <div class="panel-head"><div><h2>New email analysis</h2><p>File contents are parsed as untrusted evidence; HTML is never rendered.</p></div><span class="badge">RFC 5322 · deterministic</span></div>
        <div class="panel-body">
          <label class="dropzone" id="dropZone" for="fileInput">
            <span class="upload-icon" aria-hidden="true">↑</span><strong>Drop an .eml file here</strong><span>or click to browse · maximum 10 MiB</span><span class="file-name" id="fileName">No file selected</span>
          </label>
          <input class="file-input" id="fileInput" type="file" accept=".eml,message/rfc822" aria-label="Choose an EML file">
          <div class="form-row"><label for="token">Gateway API key</label><input class="auth-input" id="token" type="password" autocomplete="off" placeholder="Optional for local use"></div>
          <div class="action-row"><button type="button" id="analyzeNow">Analyze now</button><button type="button" class="button-secondary" id="queueFile">Add to queue</button></div>
          <p class="inline-note">Use <strong>Analyze now</strong> for an immediate report. <strong>Add to queue</strong> returns a job ID and records worker execution details.</p>
          <div class="notice" id="uploadStatus" role="status" aria-live="polite"></div>
        </div>
      </article>

      <article class="panel section-anchor" id="queue-section">
        <div class="panel-head"><div><h2>Analysis queue</h2><p id="historySummary">Recent jobs, risk summary, and worker execution trail.</p></div><div class="queue-toolbar"><input class="filter-input" id="jobFilter" type="search" placeholder="Filter job ID…" aria-label="Filter jobs"><button class="button-quiet button-small" type="button" id="refreshQueueAlt" aria-label="Refresh queue">↻</button></div></div>
        <div class="table-wrap">
          <table class="job-table"><thead><tr><th>Job</th><th>Type</th><th>Status</th><th>Risk</th><th>Submitted</th><th>Runtime</th><th></th></tr></thead><tbody id="jobRows"><tr><td class="empty" colspan="7">Loading queue history…</td></tr></tbody></table>
        </div>
        <div class="table-footer"><span id="historyCount">—</span><span>History is retained up to 5,000 jobs · results expire after 24 hours</span></div>
      </article>
    </section>

    <section class="panel detail-panel section-anchor" id="jobDetailSection">
      <div class="panel-head"><div><h2>Job inspection</h2><p>Per-stage status and duration, tools, network activity, and the complete deterministic report.</p></div></div>
      <div id="jobDetail" class="detail-placeholder">Select a queued job above to inspect its execution record.</div>
    </section>

    <section class="section-anchor" id="reportSection">
      <div class="section-label"><div><h2>Immediate analysis report</h2><p>Results from “Analyze now” appear here. Untrusted email content is displayed as text only.</p></div></div>
      <div id="analysisReport" class="panel detail-placeholder">No synchronous analysis has been run in this session.</div>
    </section>
    <footer class="footer">Phish Gateway · No LLM is used in this service · Reputation lookups run only when configured · <a href="/health">Service health</a></footer>
  </main>
</div>
<script>
const fileInput=document.getElementById('fileInput');
const dropZone=document.getElementById('dropZone');
const tokenInput=document.getElementById('token');
const uploadStatus=document.getElementById('uploadStatus');
const jobRows=document.getElementById('jobRows');
let selectedFile=null;
let jobs=[];
let selectedJobId=null;
let selectedJobStatus=null;
let queueRefreshInFlight=false;

function authHeaders(extra={}) {
  const headers={...extra};
  if(tokenInput.value.trim()) headers.Authorization='Bearer '+tokenInput.value.trim();
  return headers;
}
async function responseJson(response) {
  let data={};
  try { data=await response.json(); } catch (_) {}
  if(!response.ok) throw new Error(data.detail||`Request failed (HTTP ${response.status})`);
  return data;
}
function setNotice(message,type='') {
  uploadStatus.textContent=message;
  uploadStatus.className='notice visible'+(type?' '+type:'');
}
function formatTime(value) {
  if(!value) return '—';
  const date=new Date(value);
  return Number.isNaN(date.getTime())?value:date.toLocaleString();
}
function formatDuration(value) {
  if(value===null||value===undefined) return '—';
  return value<1000?`${value} ms`:`${(value/1000).toFixed(2)} s`;
}
function badgeClass(status) {
  return ['queued','processing','completed','failed','expired'].includes(status)?status:'unknown';
}
function riskClass(score) {
  if(typeof score!=='number') return '';
  return score>=70?'risk-high':score>=40?'risk-med':'risk-low';
}
function addText(parent,tag,className,text) {
  const element=document.createElement(tag);
  if(className) element.className=className;
  element.textContent=text??'';
  parent.append(element);
  return element;
}
function setFile(file) {
  selectedFile=null;
  if(!file) return;
  if(!file.name.toLowerCase().endsWith('.eml')) { fileInput.value='';document.getElementById('fileName').textContent='No file selected';setNotice('Choose an .eml file to continue.','error');return; }
  if(file.size>10*1024*1024) { fileInput.value='';document.getElementById('fileName').textContent='No file selected';setNotice('File exceeds the 10 MiB upload limit.','error');return; }
  selectedFile=file;
  document.getElementById('fileName').textContent=`${file.name} · ${(file.size/1024).toFixed(1)} KiB`;
  uploadStatus.className='notice';
  uploadStatus.textContent='';
}
function setBusy(busy) {
  document.getElementById('analyzeNow').disabled=busy;
  document.getElementById('queueFile').disabled=busy;
  document.getElementById('analyzeNow').textContent=busy?'Analyzing…':'Analyze now';
}
function renderReport(report) {
  const root=document.getElementById('analysisReport');
  root.replaceChildren();
  root.className='panel panel-body';
  const risk=report.risk||{};
  const heading=document.createElement('div');
  heading.className='detail-title';
  addText(heading,'h3','',`Analysis ${report.report_id||''}`);
  addText(heading,'span',`badge ${riskClass(risk.score)}`,risk.severity||'UNKNOWN');
  root.append(heading);
  const summary=document.createElement('div');
  summary.className='risk-summary';
  addText(summary,'strong','risk-score',`${risk.score??'—'} / 100`);
  const caption=document.createElement('div');
  addText(caption,'div','risk-caption',`Deterministic score · ${report.analysis?.status||'status unavailable'}`);
  const rules=document.createElement('div');
  rules.className='rule-list';
  for(const rule of risk.triggered_rules||[]) addText(rules,'span','rule-chip',`${rule.rule} +${rule.weight}`);
  if(!(risk.triggered_rules||[]).length) addText(rules,'span','rule-chip','No rules triggered');
  caption.append(rules);summary.append(caption);root.append(summary);
  const grid=document.createElement('div');grid.className='report-grid';
  for(const [title,value] of [
    ['Header forensics',report.headers],['DNS & WHOIS',report.domains],['Defanged URLs',report.urls],
    ['Attachment inspection',report.attachments],['Threat intelligence',report.threat_intelligence],
  ]) {
    const card=document.createElement('section');card.className='report-card';
    addText(card,'h3','',title);
    addText(card,'pre','',JSON.stringify(value??{},null,2));
    grid.append(card);
  }
  root.append(grid);
  const details=document.createElement('details');details.className='json-details';
  addText(details,'summary','','Full raw JSON report');
  addText(details,'pre','',JSON.stringify(report,null,2));root.append(details);
  document.getElementById('reportSection').scrollIntoView({behavior:'smooth',block:'start'});
}
async function analyzeNow() {
  if(!selectedFile) { setNotice('Select an .eml file before starting analysis.','error'); return; }
  setBusy(true);setNotice('Running deterministic analysis. DNS/WHOIS checks may take a few seconds.');
  try {
    const form=new FormData();form.append('file',selectedFile);
    const response=await fetch('/analyze/eml',{method:'POST',headers:authHeaders(),body:form});
    const report=await responseJson(response);
    renderReport(report);setNotice('Analysis completed successfully.','success');
  } catch(error) { setNotice(`Analysis failed: ${error.message}`,'error'); }
  finally { setBusy(false); }
}
async function enqueueFile() {
  if(!selectedFile) { setNotice('Select an .eml file before adding a job.','error'); return; }
  setBusy(true);document.getElementById('queueFile').textContent='Queueing…';setNotice('Submitting job to the Redis-backed worker queue.');
  try {
    const form=new FormData();form.append('file',selectedFile);
    const response=await fetch('/queue/submit',{method:'POST',headers:authHeaders(),body:form});
    const result=await responseJson(response);
    selectedJobId=result.job_id;
    selectedJobStatus=null;
    setNotice(`Job ${result.job_id} added to the queue.`, 'success');
    await refreshQueue();
    document.getElementById('queue-section').scrollIntoView({behavior:'smooth',block:'start'});
  } catch(error) { setNotice(`Could not enqueue file: ${error.message}`,'error'); }
  finally { setBusy(false);document.getElementById('queueFile').textContent='Add to queue'; }
}
function renderJobRows() {
  const query=document.getElementById('jobFilter').value.trim().toLowerCase();
  const visible=jobs.filter(job=>`${job.job_id||''} ${job.kind||''} ${job.status||''}`.toLowerCase().includes(query));
  jobRows.replaceChildren();
  if(!visible.length) {
    const row=document.createElement('tr');const cell=addText(row,'td','empty',jobs.length?'No jobs match this filter.':'No queued jobs yet.');cell.colSpan=7;jobRows.append(row);return;
  }
  for(const job of visible) {
    const row=document.createElement('tr');
    if(job.job_id===selectedJobId) row.classList.add('selected');
    const id=addText(row,'td','job-id',job.job_id||'Unknown ID');id.title=job.job_id||'';
    addText(row,'td','job-type',job.kind||'Legacy');
    const statusCell=document.createElement('td');addText(statusCell,'span',`badge ${badgeClass(job.status)}`,(job.status||'unknown').replaceAll('_',' '));row.append(statusCell);
    const risk=job.report_summary?.risk_score;
    addText(row,'td',riskClass(risk),typeof risk==='number'?`${risk} · ${job.report_summary.severity||''}`:'—');
    addText(row,'td','',formatTime(job.submitted_at));
    addText(row,'td','',formatDuration(job.duration_ms));
    const viewCell=document.createElement('td');const button=addText(viewCell,'button','button-quiet button-small','Inspect');button.type='button';button.setAttribute('aria-label',`Inspect job ${job.job_id}`);button.addEventListener('click',()=>viewJob(job.job_id));row.append(viewCell);
    row.addEventListener('click',event=>{if(event.target!==button)viewJob(job.job_id);});
    jobRows.append(row);
  }
}
function renderJobDetail(job) {
  const root=document.getElementById('jobDetail');root.replaceChildren();root.className='panel-body';
  const heading=document.createElement('div');heading.className='detail-title';
  addText(heading,'h3','',job.job_id||'Job details');
  addText(heading,'span',`badge ${badgeClass(job.status)}`,(job.status||'unknown').replaceAll('_',' '));root.append(heading);
  const meta=document.createElement('div');meta.className='detail-meta';
  for(const [label,value] of [
    ['Type',job.kind||'Legacy job'],['Submitted',formatTime(job.submitted_at)],
    ['Queue wait',formatDuration(job.queue_wait_ms)],['Runtime',formatDuration(job.duration_ms)],
  ]) {const cell=document.createElement('div');cell.className='meta-cell';addText(cell,'span','',label);addText(cell,'strong','',value);meta.append(cell);}
  root.append(meta);
  if(job.error) addText(root,'div','notice visible error',`Job error: ${job.error}`);
  const report=job.report||{};
  const risk=report.risk||job.report_summary||{};
  const score=risk.score??risk.risk_score;
  if(score!==undefined) {
    const summary=document.createElement('div');summary.className='risk-summary';
    addText(summary,'strong','risk-score',`${score} / 100`);
    const caption=document.createElement('div');addText(caption,'div','risk-caption',risk.severity||'Risk score');
    const rules=document.createElement('div');rules.className='rule-list';
    for(const rule of risk.triggered_rules||[]) addText(rules,'span','rule-chip',typeof rule==='string'?rule:`${rule.rule} +${rule.weight}`);
    if(!(risk.triggered_rules||[]).length) addText(rules,'span','rule-chip','No rules triggered');
    caption.append(rules);summary.append(caption);root.append(summary);
  }
  const execution=job.execution||{};
  const toolList=addText(root,'div','inline-note',`Tools recorded: ${(execution.tools_used||[]).join(' · ')||'No execution metadata recorded for this legacy job.'}`);
  const steps=document.createElement('div');steps.className='step-list';
  for(const step of execution.steps||[]) {
    const item=document.createElement('div');item.className='step';
    const description=document.createElement('div');addText(description,'div','step-name',step.name||'Analysis stage');
    addText(description,'div','step-tool',(step.tools||[]).join(' · '));item.append(description);
    addText(item,'span',`step-status ${step.status==='error'||step.status==='partial'?step.status:''}`,step.status||'unknown');
    addText(item,'span','step-time',formatDuration(step.duration_ms));steps.append(item);
  }
  if(steps.childElementCount) {addText(root,'h3','','Processing stages');root.append(steps);}
  const actions=execution.network_actions||{};
  if(Object.keys(actions).length) {
    const actionDetails=document.createElement('details');actionDetails.className='json-details';
    addText(actionDetails,'summary','','Network checks & reputation provider status');
    addText(actionDetails,'pre','',JSON.stringify(actions,null,2));root.append(actionDetails);
  }
  if(execution.commands_note) addText(root,'div','inline-note',`${execution.commands_note} Commands recorded: ${(execution.commands_executed||[]).length}.`);
  if(report && Object.keys(report).length) {
    const reportDetails=document.createElement('details');reportDetails.className='json-details';
    addText(reportDetails,'summary','','Full deterministic report');
    addText(reportDetails,'pre','',JSON.stringify(report,null,2));root.append(reportDetails);
  }
  const executionDetails=document.createElement('details');executionDetails.className='json-details';
  addText(executionDetails,'summary','','Raw execution metadata');
  addText(executionDetails,'pre','',JSON.stringify(execution,null,2));root.append(executionDetails);
}
async function viewJob(jobId) {
  selectedJobId=jobId;renderJobRows();
  const root=document.getElementById('jobDetail');root.className='detail-placeholder';root.textContent='Loading job result…';
  try {
    const response=await fetch('/queue/result/'+encodeURIComponent(jobId),{headers:authHeaders()});
    const result=await responseJson(response);selectedJobStatus=result.status;renderJobDetail(result);
  } catch(error) {root.className='detail-placeholder';root.textContent=`Could not load job: ${error.message}`;}
}
async function refreshQueue() {
  if(queueRefreshInFlight) return;
  queueRefreshInFlight=true;
  document.getElementById('refreshQueue').disabled=true;
  try {
    const headers=authHeaders();
    const [statsResponse,historyResponse]=await Promise.all([
      fetch('/queue/stats',{headers}),fetch('/queue/history?limit=100',{headers}),
    ]);
    const [stats,history]=await Promise.all([responseJson(statsResponse),responseJson(historyResponse)]);
    document.getElementById('statQueued').textContent=stats.queued;
    document.getElementById('statProcessing').textContent=stats.processing;
    document.getElementById('statCompleted').textContent=stats.completed_total;
    document.getElementById('statFailed').textContent=stats.failed_total;
    document.getElementById('workerNote').textContent=`Worker ${stats.worker_status} · ${stats.processed_total} processed total`;
    const state=document.getElementById('serviceState');state.className=`service-state ${stats.worker_status==='running'?'ok':'error'}`;
    state.lastElementChild.textContent=stats.worker_status==='running'?'Worker online':'Worker stopped';
    jobs=history.jobs||[];
    document.getElementById('historySummary').textContent=`${history.total} recent job records · auto-refreshes every 10 seconds`;
    document.getElementById('historyCount').textContent=`Showing ${jobs.length} of ${history.total} retained records`;
    document.getElementById('lastUpdated').textContent=`Updated ${new Date().toLocaleTimeString()}`;
    renderJobRows();
    const selectedJob=jobs.find(job=>job.job_id===selectedJobId);
    if(selectedJob&&selectedJob.status!==selectedJobStatus) await viewJob(selectedJobId);
  } catch(error) {
    const state=document.getElementById('serviceState');state.className='service-state error';state.lastElementChild.textContent='Gateway unavailable';
    document.getElementById('historySummary').textContent=`Could not refresh queue: ${error.message}`;
    if(!jobs.length){jobRows.replaceChildren();const row=document.createElement('tr');const cell=addText(row,'td','empty',`Queue unavailable: ${error.message}`);cell.colSpan=7;jobRows.append(row);}
  } finally {
    queueRefreshInFlight=false;document.getElementById('refreshQueue').disabled=false;
  }
}
fileInput.addEventListener('change',()=>setFile(fileInput.files[0]));
document.getElementById('analyzeNow').addEventListener('click',analyzeNow);
document.getElementById('queueFile').addEventListener('click',enqueueFile);
document.getElementById('refreshQueue').addEventListener('click',refreshQueue);
document.getElementById('refreshQueueAlt').addEventListener('click',refreshQueue);
document.getElementById('jobFilter').addEventListener('input',renderJobRows);
for(const name of ['dragenter','dragover']) dropZone.addEventListener(name,event=>{event.preventDefault();dropZone.classList.add('drag');});
for(const name of ['dragleave','drop']) dropZone.addEventListener(name,event=>{event.preventDefault();dropZone.classList.remove('drag');});
dropZone.addEventListener('drop',event=>setFile(event.dataTransfer.files[0]));
refreshQueue();setInterval(refreshQueue,10000);
</script>
</body>
</html>"""
