from __future__ import annotations

import base64
import asyncio
import hmac
import json
import os
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from redis.asyncio import Redis
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.concurrency import run_in_threadpool

from app.analyzer import MAX_EML_BYTES, MAX_JSON_BYTES, analyze_eml_bytes, analyze_json
from app.port_forward import start_port_forwarders, stop_port_forwarders
from app.worker import QUEUE_NAME, consume_queue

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
    redis: Redis = request.app.state.redis
    ttl = max(60, int(os.getenv("RESULT_TTL_SECONDS", "86400")))
    try:
        async with redis.pipeline(transaction=True) as pipeline:
            pipeline.set(f"phish_job:{job_id}", json.dumps(payload), ex=ttl)
            pipeline.set(
                f"phish_result:{job_id}",
                json.dumps({"job_id": job_id, "status": "queued"}),
                ex=ttl,
            )
            pipeline.rpush(QUEUE_NAME, job_id)
            await pipeline.execute()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Unable to enqueue job: {type(exc).__name__}") from exc
    return {"job_id": job_id, "status": "queued", "result_key": f"phish_result:{job_id}"}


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
        return JSONResponse(content=json.loads(result))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="Stored result is invalid") from exc


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTML


HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phish Gateway</title><style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#111c2f;--line:#253650;--text:#e5edf8;--muted:#9fb0c7;--accent:#5dd6c0}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}
main{max-width:1120px;margin:40px auto;padding:0 20px}h1{margin-bottom:4px}p,.muted{color:var(--muted)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px;margin:18px 0}
.drop{border:2px dashed #41627e;text-align:center;padding:32px;border-radius:10px}.drop.drag{border-color:var(--accent)}
input,button{font:inherit}input[type=file],input[type=password]{max-width:100%;padding:10px;color:var(--text)}
button{background:var(--accent);border:0;border-radius:7px;padding:10px 18px;font-weight:700;cursor:pointer}
pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:620px;overflow:auto;background:#08101c;padding:16px;border-radius:8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}.card{padding:14px;border:1px solid var(--line);border-radius:8px}
.score{font-size:28px;font-weight:800}.error{color:#ff8989}
</style></head><body><main>
<h1>Deterministic Phish Gateway</h1><p>Local analysis console. Email text is untrusted; body content is never rendered here.</p>
<section class="panel"><div class="drop" id="drop"><strong>Drop an .eml file here</strong><p>or select a file (10 MiB maximum)</p>
<input id="file" type="file" accept=".eml,message/rfc822"><p><label>API Bearer key (if configured): <input id="token" type="password" autocomplete="off"></label></p>
<button id="analyze">Analyze email</button></div><p id="status" aria-live="polite"></p></section>
<div id="report"></div><section class="panel"><h2>Raw deterministic report</h2><pre id="raw">No report yet.</pre></section></main>
<script>
const fileInput=document.querySelector('#file'),drop=document.querySelector('#drop'),status=document.querySelector('#status');
const escapeText=v=>String(v??'');function showReport(r){
 document.querySelector('#raw').textContent=JSON.stringify(r,null,2);const root=document.querySelector('#report');root.replaceChildren();
 const add=(title,body)=>{const s=document.createElement('section');s.className='panel';const h=document.createElement('h2');h.textContent=title;s.append(h);const pre=document.createElement('pre');pre.textContent=JSON.stringify(body,null,2);s.append(pre);root.append(s)};
 const summary=document.createElement('section');summary.className='panel';const h=document.createElement('h2');h.textContent='Deterministic risk';summary.append(h);
 const score=document.createElement('div');score.className='score';score.textContent=`${r.risk.score}/100 — ${r.risk.severity}`;summary.append(score);
 const rules=document.createElement('pre');rules.textContent=JSON.stringify(r.risk.triggered_rules,null,2);summary.append(rules);root.append(summary);
 add('Headers',r.headers);add('DNS & WHOIS',r.domains);add('Defanged URLs',r.urls);add('Attachment hashes',r.attachments);add('Analysis steps',r.analysis.steps)
}
async function submit(file){if(!file)return;status.textContent='Analyzing…';status.className='';const form=new FormData();form.append('file',file);
 try{const response=await fetch('/analyze/eml',{method:'POST',headers:document.querySelector('#token').value?{Authorization:'Bearer '+document.querySelector('#token').value}:{},body:form});
 const data=await response.json();if(!response.ok)throw Error(data.detail||response.statusText);showReport(data);status.textContent='Analysis completed.'}
 catch(e){status.textContent='Analysis failed: '+e.message;status.className='error'}}
document.querySelector('#analyze').onclick=()=>submit(fileInput.files[0]);fileInput.onchange=()=>{if(fileInput.files[0])submit(fileInput.files[0])};
for(const name of ['dragenter','dragover'])drop.addEventListener(name,e=>{e.preventDefault();drop.classList.add('drag')});
for(const name of ['dragleave','drop'])drop.addEventListener(name,e=>{e.preventDefault();drop.classList.remove('drag')});
drop.addEventListener('drop',e=>submit(e.dataTransfer.files[0]));
</script></body></html>"""
