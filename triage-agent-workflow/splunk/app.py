from __future__ import annotations

import hmac
import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

DB_PATH = Path(os.getenv("SPLUNK_DB_PATH", "data/splunk_events.db"))
MAX_EVENT_BYTES = 128 * 1024
MAX_HEC_BODY_BYTES = 512 * 1024
MAX_SEARCH_LIMIT = 100
MAX_TRIAGE_EVENTS = 25
TRIAGE_AGENT_URL = os.getenv("TRIAGE_AGENT_URL", "http://triage-agent:8000/triage")
TRIAGE_FORWARD_TIMEOUT_SECONDS = max(
    10.0, min(600.0, float(os.getenv("TRIAGE_FORWARD_TIMEOUT_SECONDS", "480")))
)

EMAIL_RULE = "External Sender + Unusual TLD"
PROCESS_RULE = "Uncommon Parent-Child Process Relationship"
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "us",
    "uk", "ca", "de", "fr", "au", "nz", "jp", "ch", "info", "biz",
}
UNUSUAL_TLDS = {"xyz", "top", "online", "click", "zip", "mov", "buzz", "rest", "work"}
SUSPICIOUS_PARENT_CHILD = {
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"),
    ("outlook.exe", "powershell.exe"),
    ("outlook.exe", "cmd.exe"),
    ("wscript.exe", "powershell.exe"),
    ("cscript.exe", "powershell.exe"),
    ("powershell.exe", "rundll32.exe"),
}

app = FastAPI(title="Splunk-Light HEC & Search", version="1.0.0")


class TuneRequest(BaseModel):
    decision: Literal["approved_all", "approved_verdict_only"]
    case_id: str = Field(default="", max_length=200)
    reviewer: str = Field(default="SOC Analyst", max_length=200)
    analyst_notes: str = Field(default="", max_length=2000)
    proposed_condition: str = Field(default="", max_length=4000)


class CloseAlertRequest(BaseModel):
    decision: Literal["approved_all", "approved_verdict_only"]
    status: Literal["CLOSED_BENIGN_FP", "ESCALATED", "CLOSED"]
    case_id: str = Field(default="", max_length=200)
    reviewer: str = Field(default="SOC Analyst", max_length=200)
    analyst_notes: str = Field(default="", max_length=2000)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _utcnow()).astimezone(timezone.utc).isoformat()


@contextmanager
def _db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(DB_PATH), timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=5000")
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def _record_audit(
    connection: sqlite3.Connection,
    action: str,
    target: str,
    actor: str,
    details: dict[str, Any],
) -> None:
    serialized = json.dumps(details, ensure_ascii=False)
    if len(serialized.encode("utf-8")) > 20_000:
        serialized = json.dumps({"truncated": True, "action": action}, ensure_ascii=False)
    connection.execute(
        "INSERT INTO audit_log(timestamp, action, target, actor, details_json) VALUES (?, ?, ?, ?, ?)",
        (_iso(), action, target, actor[:200], serialized),
    )


def _default_rules() -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (
            EMAIL_RULE,
            "Inbound external email sender using an uncommon top-level domain.",
            {"required_any": [], "exclusions": []},
        ),
        (
            PROCESS_RULE,
            "Sysmon process creation with an uncommon or suspicious parent-child relationship.",
            {"required_any": [], "exclusions": []},
        ),
    ]


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _db() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                sourcetype TEXT NOT NULL DEFAULT '',
                sender TEXT NOT NULL DEFAULT '',
                process_name TEXT NOT NULL DEFAULT '',
                parent_process TEXT NOT NULL DEFAULT '',
                event_json TEXT NOT NULL,
                ingested_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_host_time ON events(host, event_time);
            CREATE INDEX IF NOT EXISTS idx_events_sender ON events(sender);
            CREATE INDEX IF NOT EXISTS idx_events_process ON events(process_name, parent_process);
            CREATE TABLE IF NOT EXISTS rules (
                rule_name TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                tuning_json TEXT NOT NULL,
                proposed_condition TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                event_id INTEGER NOT NULL REFERENCES events(id),
                rule_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                closed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at);
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                actor TEXT NOT NULL,
                details_json TEXT NOT NULL
            );
            """
        )
        for rule_name, description, tuning in _default_rules():
            connection.execute(
                """INSERT OR IGNORE INTO rules
                   (rule_name, description, enabled, tuning_json, proposed_condition, updated_at)
                   VALUES (?, ?, 1, ?, '', ?)""",
                (rule_name, description, json.dumps(tuning), _iso()),
            )
        count = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        if count == 0:
            samples = [
                {
                    "time": _iso(),
                    "host": "mail-gateway-01",
                    "source": "mail",
                    "sourcetype": "email",
                    "event": {
                        "datasource": "email",
                        "direction": "inbound",
                        "sender": "billing@unusual.qxyz",
                        "recipient": "analyst@example.com",
                        "subject": "Invoice review",
                        "url_count": 1,
                        "has_link": True,
                        "auth_result": "spf=fail; dmarc=fail",
                    },
                },
                {
                    "time": _iso(),
                    "host": "win-3459",
                    "source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                    "sourcetype": "sysmon",
                    "event": {
                        "datasource": "sysmon",
                        "EventCode": 1,
                        "host": {"name": "win-3459"},
                        "process": {
                            "name": "svchost.exe",
                            "command_line": r"C:\Windows\System32\svchost.exe -k wsappx -p",
                            "parent": {"name": "winword.exe"},
                        },
                    },
                },
            ]
            for sample in samples:
                _ingest(connection, sample)


def _nested(event: Any, path: str) -> Any:
    if not isinstance(event, dict):
        return None
    if path in event:
        return event[path]
    current: Any = event
    for component in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(component)
    return current


def _first(event: Any, *paths: str) -> Any:
    for path in paths:
        value = _nested(event, path)
        if value not in (None, ""):
            return value
    return ""


def _text(value: Any, limit: int = 1024) -> str:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    return str(value or "").replace("\x00", "")[:limit]


def _event_time(value: Any) -> str:
    if isinstance(value, (int, float)):
        try:
            return _iso(datetime.fromtimestamp(float(value), timezone.utc))
        except (OverflowError, OSError, ValueError):
            raise HTTPException(status_code=422, detail="Invalid HEC event time")
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return _iso(parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc))
        except ValueError:
            return value[:100]
    return _iso()


def _basename(value: Any) -> str:
    return _text(value).replace("\\", "/").rsplit("/", 1)[-1].lower()


def _extract_columns(payload: dict[str, Any]) -> dict[str, str]:
    event = payload.get("event")
    if isinstance(event, str):
        try:
            parsed = json.loads(event)
            if isinstance(parsed, dict):
                event = parsed
        except json.JSONDecodeError:
            pass
    event = event if isinstance(event, dict) else {}
    process_name = _basename(_first(event, "process.name", "process_name", "Image", "NewProcessName"))
    parent = _basename(_first(
        event, "process.parent.name", "parent_process", "ParentImage", "ParentProcessName"
    ))
    return {
        "host": _text(payload.get("host") or _first(event, "host.name", "host", "Computer"), 255),
        "source": _text(payload.get("source"), 255),
        "sourcetype": _text(payload.get("sourcetype"), 255),
        "sender": _text(_first(event, "sender", "email.sender", "from", "mail.from"), 320),
        "process_name": process_name,
        "parent_process": parent,
    }


def _unusual_tld(sender: str) -> bool:
    if "@" not in sender:
        return False
    domain = sender.rsplit("@", 1)[1].strip().rstrip(">").lower()
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    return tld in UNUSUAL_TLDS or tld not in COMMON_TLDS


def _internal_domains() -> set[str]:
    return {
        item.strip().lower().lstrip("@")
        for item in os.getenv("INTERNAL_EMAIL_DOMAINS", "example.com").split(",")
        if item.strip()
    }


def _is_external_sender(event: dict[str, Any], sender: str) -> bool:
    external = _first(event, "external_sender", "email.external_sender")
    if external not in (None, ""):
        return str(external).lower() in {"true", "1", "yes"}
    direction = str(_first(event, "direction", "email.direction")).lower()
    if direction in {"inbound", "external", "incoming"}:
        return True
    if direction in {"outbound", "internal", "outgoing"}:
        return False
    domain = sender.rsplit("@", 1)[-1].strip().lower()
    return not any(domain == item or domain.endswith("." + item) for item in _internal_domains())


def _email_indicators(event: dict[str, Any]) -> dict[str, bool]:
    content = _text(_first(event, "content", "body", "email.body"), 20_000)
    link_value = _first(event, "has_link", "url_count", "urls", "links")
    attachment_value = _first(event, "has_attachment", "attachment_count", "attachment", "attachments")
    auth_value = _text(_first(event, "auth_result", "authentication_result", "authentication_results"), 2000).lower()

    def positive(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return value > 0
        if isinstance(value, (list, dict)):
            return bool(value)
        return str(value or "").strip().lower() not in {"", "0", "false", "no", "none", "null", "[]", "{}"}

    return {
        "has_link": positive(link_value) or bool(re.search(r"https?://", content, re.I)),
        "has_attachment": positive(attachment_value),
        "spf_dmarc_fail": bool(re.search(r"(?:spf|dmarc)\s*=\s*(?:fail|softfail)", auth_value)),
    }


def _match_tuning(rule_name: str, event: dict[str, Any], tuning: dict[str, Any]) -> bool:
    if rule_name == EMAIL_RULE:
        requirements = tuning.get("required_any") or []
        if requirements:
            indicators = _email_indicators(event)
            if not any(indicators.get(item, False) for item in requirements):
                return False
    if rule_name == PROCESS_RULE:
        process_name = _basename(_first(event, "process.name", "process_name", "Image", "NewProcessName"))
        command = _text(_first(event, "process.command_line", "command_line", "CommandLine"), 4000).lower()
        for exclusion in tuning.get("exclusions") or []:
            if (
                process_name == exclusion.get("process_name", "").lower()
                and exclusion.get("command_line_contains", "").lower() in command
            ):
                return False
    return True


def _detection_matches(rule_name: str, payload: dict[str, Any], columns: dict[str, str]) -> bool:
    event = payload.get("event")
    if not isinstance(event, dict):
        event = {}
    datasource = _text(_first(event, "datasource", "category", "event_type")).lower()
    sourcetype = columns["sourcetype"].lower()
    if rule_name == EMAIL_RULE:
        sender = columns["sender"]
        if not sender or not _is_external_sender(event, sender) or not _unusual_tld(sender):
            return False
        return True
    if rule_name == PROCESS_RULE:
        event_code = str(_first(event, "EventCode", "event.code", "event_code"))
        is_process_event = (
            event_code == "1"
            or "sysmon" in sourcetype
            or datasource in {"sysmon", "endpoint", "process"}
        )
        if not is_process_event or not columns["process_name"]:
            return False
        parent = columns["parent_process"]
        child = columns["process_name"]
        suspicious = (parent, child) in SUSPICIOUS_PARENT_CHILD or (
            child == "svchost.exe" and parent != "services.exe"
        )
        return suspicious
    return False


def _ingest(connection: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    event = payload.get("event")
    serialized = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    if len(serialized.encode("utf-8")) > MAX_EVENT_BYTES:
        raise HTTPException(status_code=413, detail=f"Event exceeds {MAX_EVENT_BYTES} byte limit")
    columns = _extract_columns(payload)
    cursor = connection.execute(
        """INSERT INTO events
           (event_time, host, source, sourcetype, sender, process_name, parent_process, event_json, ingested_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            _event_time(payload.get("time")),
            columns["host"],
            columns["source"],
            columns["sourcetype"],
            columns["sender"],
            columns["process_name"],
            columns["parent_process"],
            serialized,
            _iso(),
        ),
    )
    event_id = int(cursor.lastrowid)
    alerts = []
    for row in connection.execute("SELECT * FROM rules WHERE enabled=1"):
        tuning = json.loads(row["tuning_json"])
        if _detection_matches(row["rule_name"], payload, columns) and _match_tuning(
            row["rule_name"], event if isinstance(event, dict) else {}, tuning
        ):
            alert_id = str(uuid.uuid4())
            details = {
                "event_id": event_id,
                "host": columns["host"],
                "sender": columns["sender"],
                "process_name": columns["process_name"],
                "parent_process": columns["parent_process"],
            }
            connection.execute(
                """INSERT INTO alerts(alert_id, event_id, rule_name, status, details_json, created_at)
                   VALUES (?, ?, ?, 'OPEN', ?, ?)""",
                (alert_id, event_id, row["rule_name"], json.dumps(details), _iso()),
            )
            alerts.append({"alert_id": alert_id, "rule_name": row["rule_name"], "status": "OPEN"})
    return {"event_id": event_id, "alerts": alerts}


async def require_token(request: Request) -> None:
    expected = os.getenv("SPLUNK_HEC_TOKEN", "")
    if not expected:
        return
    authorization = request.headers.get("authorization", "")
    prefix = "Splunk "
    if not authorization.startswith(prefix) or not hmac.compare_digest(authorization[len(prefix):], expected):
        raise HTTPException(status_code=401, detail="Invalid or missing Splunk token")


async def _read_limited_body(request: Request) -> bytes:
    content_length = request.headers.get("content-length", "")
    if content_length:
        try:
            if int(content_length) > MAX_HEC_BODY_BYTES:
                raise HTTPException(status_code=413, detail="HEC request exceeds body size limit")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc
    chunks = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_HEC_BODY_BYTES:
            raise HTTPException(status_code=413, detail="HEC request exceeds body size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _rule_rows(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = connection.execute("SELECT * FROM rules ORDER BY rule_name").fetchall()
    return [
        {
            "name": row["rule_name"],
            "description": row["description"],
            "enabled": bool(row["enabled"]),
            "tuning": json.loads(row["tuning_json"]),
            "proposed_condition": row["proposed_condition"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.get("/health")
def health():
    with _db() as connection:
        count = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {
        "status": "ok",
        "service": "splunk-light",
        "events": count,
        "hec_token_configured": bool(os.getenv("SPLUNK_HEC_TOKEN")),
    }


@app.get("/", response_class=HTMLResponse)
def browser_console():
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0a111c"><title>Splunk-Light | SOC Telemetry</title><style>
:root{color-scheme:dark;--bg:#0a111c;--surface:#101a28;--surface-2:#142131;--soft:#0d1724;--line:#263648;--line-2:#35495f;--text:#edf4fb;--muted:#94a6b8;--faint:#6f8296;--cyan:#5eead4;--blue:#8ab4ff;--green:#61d6a5;--amber:#f4c66b;--red:#ff7f87;--radius:13px}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:82px}body{margin:0;min-width:320px;background:radial-gradient(ellipse at 82% -15%,#173047 0,transparent 35%),var(--bg);color:var(--text);font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}button,input,select{font:inherit}a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
.topbar{height:66px;position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;gap:15px;padding:0 clamp(16px,4vw,54px);border-bottom:1px solid var(--line);background:#0a111ce8;backdrop-filter:blur(16px)}.brand{display:flex;align-items:center;gap:11px}.brand-mark{width:35px;height:35px;display:grid;place-items:center;border:1px solid #3c726d;border-radius:10px;background:#12312f;color:var(--cyan);font-size:11px;font-weight:900}.brand-title{font-weight:780}.brand-sub{display:block;color:var(--muted);font-size:10px}.top-actions{display:flex;align-items:center;gap:8px}.state{display:inline-flex;align-items:center;gap:7px;padding:5px 10px;border:1px solid var(--line);border-radius:999px;color:var(--muted);font-size:10px;font-weight:750;text-transform:uppercase;letter-spacing:.04em}.dot{width:7px;height:7px;border-radius:50%;background:var(--faint)}.state.ok .dot{background:var(--green);box-shadow:0 0 9px #61d6a577}.state.error .dot{background:var(--red)}
main{width:min(1480px,100%);margin:0 auto;padding:28px clamp(16px,4vw,54px) 48px}.heading{display:flex;justify-content:space-between;align-items:flex-end;gap:20px;margin:8px 0 22px}.eyebrow{color:var(--cyan);font-size:10px;font-weight:850;letter-spacing:.15em;text-transform:uppercase}h1{margin:5px 0;font-size:clamp(25px,3vw,34px);line-height:1.15;letter-spacing:-.035em}.heading p{margin:0;color:var(--muted);font-size:12px}.heading-actions{display:flex;align-items:center;gap:8px}.button,button{padding:9px 13px;border:1px solid var(--line-2);border-radius:8px;background:#1b2b3c;color:var(--text);font-size:12px;font-weight:750;cursor:pointer}.button-primary{border-color:transparent;background:var(--cyan);color:#06241f}.button:hover:not(:disabled){filter:brightness(1.1)}button:disabled{opacity:.55;cursor:wait}button:focus-visible,input:focus-visible,select:focus-visible,a:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}
.overview{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:11px}.metric{padding:15px 17px;border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(145deg,#132233,#101a28 75%)}.metric-label{color:var(--muted);font-size:10px;font-weight:750;letter-spacing:.08em;text-transform:uppercase}.metric-value{display:block;margin:6px 0;font-size:27px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums}.metric-note{color:var(--faint);font-size:10px}.metric.open .metric-value{color:var(--amber)}.metric.enabled .metric-value{color:var(--green)}.metric.event .metric-value{color:var(--blue)}
.panel{margin-top:15px;border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(155deg,#121f2e,#101a28 70%);overflow:hidden}.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px;border-bottom:1px solid var(--line)}.panel-head h2{margin:0;font-size:14px}.panel-head p{margin:3px 0 0;color:var(--muted);font-size:11px}.panel-body{padding:16px 18px}.token-input,.filter-control{min-width:0;padding:9px 10px;border:1px solid var(--line);border-radius:8px;background:var(--soft);color:var(--text);font-size:12px}.token-input{width:min(250px,40vw)}.filter-form{display:grid;grid-template-columns:repeat(5,minmax(100px,1fr)) auto;gap:8px;align-items:end}.filter-form label{display:block;color:var(--muted);font-size:10px}.filter-control{display:block;width:100%;margin-top:4px}.hint{margin-top:9px;color:var(--faint);font-size:10px}.feedback{min-height:18px;color:var(--muted);font-size:11px}.feedback.error{color:var(--red)}.feedback.success{color:var(--green)}
.table-wrap{overflow:auto}.data-table{width:100%;border-collapse:collapse;white-space:nowrap}.data-table th{padding:10px 12px;border-bottom:1px solid var(--line);color:var(--faint);font-size:9px;letter-spacing:.1em;text-align:left;text-transform:uppercase}.data-table td{padding:11px 12px;border-bottom:1px solid #203044;color:#cbd6e2;font-size:11px;vertical-align:top}.data-table tbody tr:hover{background:#ffffff06}.data-table tbody tr:last-child td{border-bottom:0}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}.host{color:var(--text);font-weight:700}.tag{display:inline-block;padding:3px 7px;border:1px solid var(--line-2);border-radius:999px;color:var(--muted);font-size:9px}.tag.open{border-color:#665730;background:#352d1d;color:#f3d48a}.tag.closed{border-color:#285849;background:#10251f;color:#8ce4ba}.tag.enabled{border-color:#285849;background:#10251f;color:#8ce4ba}.tag.disabled{background:#202b39;color:#9eacba}.event-details{min-width:260px;max-width:540px;white-space:normal}.event-details summary{color:var(--blue);cursor:pointer}.event-details pre,.rule-tuning{max-height:280px;overflow:auto;margin:8px 0 0;padding:10px;border:1px solid var(--line);border-radius:8px;background:#09121d;color:#c7d5e4;font:10px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}.rule-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px;padding:15px}.rule-card{padding:14px;border:1px solid var(--line);border-radius:11px;background:var(--soft)}.rule-title{display:flex;justify-content:space-between;align-items:flex-start;gap:10px}.rule-title h3{margin:0;font-size:12px}.rule-card p{color:var(--muted);font-size:11px}.empty{padding:28px!important;color:var(--muted)!important;text-align:center}.footer{margin-top:26px;padding-top:14px;border-top:1px solid var(--line);color:var(--faint);font-size:10px}
@media(max-width:1000px){.filter-form{grid-template-columns:repeat(3,minmax(0,1fr))}.overview{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:620px){.topbar{height:auto;min-height:62px;padding:10px 14px}.brand-sub{display:none}.top-actions{gap:5px}.heading{align-items:flex-start;flex-direction:column}.heading-actions{width:100%;justify-content:space-between}.panel-head{align-items:flex-start;flex-direction:column}.panel-body{padding:14px}.filter-form{grid-template-columns:repeat(2,minmax(0,1fr))}.rule-grid{grid-template-columns:1fr;padding:12px}.overview{gap:8px}.metric{padding:12px}.metric-value{font-size:23px}.token-input{width:160px}.data-table td,.data-table th{padding:9px}}@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
</style></head><body>
<header class="topbar"><div class="brand"><div class="brand-mark" aria-hidden="true">SL</div><div><span class="brand-title">Splunk-Light</span><span class="brand-sub">SOC telemetry &amp; detection console</span></div></div>
<div class="top-actions"><span id="connectionState" class="state"><i class="dot"></i><span>Connecting</span></span><a class="button" href="/docs">API reference</a></div></header>
<main>
<div class="heading"><div><div class="eyebrow">Security operations · SIEM compatibility layer</div><h1>Telemetry overview</h1><p>Search ingested events, review generated detections, and inspect active rule configuration.</p></div>
<div class="heading-actions"><input class="token-input" id="token" type="password" autocomplete="off" placeholder="HEC/API token" aria-label="Splunk HEC API token"><button class="button-primary" id="refresh" type="button">↻ &nbsp;Refresh data</button></div></div>
<section class="overview" aria-label="SIEM overview">
<article class="metric event"><div class="metric-label">Events matching query</div><strong class="metric-value" id="eventCount">—</strong><div class="metric-note" id="eventWindow">Last 7 days</div></article>
<article class="metric open"><div class="metric-label">Open alerts</div><strong class="metric-value" id="openAlertCount">—</strong><div class="metric-note">Needs investigation</div></article>
<article class="metric"><div class="metric-label">Alert records</div><strong class="metric-value" id="alertCount">—</strong><div class="metric-note">Latest 100 stored alerts</div></article>
<article class="metric enabled"><div class="metric-label">Active detections</div><strong class="metric-value" id="ruleCount">—</strong><div class="metric-note">Enabled rules</div></article>
</section>
<section class="panel"><div class="panel-head"><div><h2>Event search</h2><p>Filter historical telemetry by host, sender, or process context.</p></div><div id="updated" class="feedback" role="status" aria-live="polite">Waiting for first refresh…</div></div>
<div class="panel-body"><form id="filters" class="filter-form">
<label>Host<input class="filter-control" name="host" placeholder="e.g. win-3459"></label>
<label>Sender<input class="filter-control" name="sender" placeholder="email address"></label>
<label>Process<input class="filter-control" name="process_name" placeholder="svchost.exe"></label>
<label>Parent process<input class="filter-control" name="parent_process" placeholder="services.exe"></label>
<label>Time window<select class="filter-control" name="since_hours"><option value="24">24 hours</option><option value="168" selected>7 days</option><option value="720">30 days</option></select></label>
<button class="button-primary" type="submit">Search events</button></form>
<div class="hint">Search is read-only. Event payload details remain collapsed until opened.</div><div id="feedback" class="feedback" role="status" aria-live="polite"></div></div>
<div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Host</th><th>Source / type</th><th>Sender / process</th><th>Event evidence</th></tr></thead><tbody id="events"><tr><td class="empty" colspan="5">Loading telemetry…</td></tr></tbody></table></div></section>
<section class="panel"><div class="panel-head"><div><h2>Detection alerts</h2><p>Alerts created by deterministic rules at event-ingest time.</p></div></div>
<div class="table-wrap"><table class="data-table"><thead><tr><th>Status</th><th>Rule</th><th>Host</th><th>Created</th><th>Alert ID</th></tr></thead><tbody id="alerts"><tr><td class="empty" colspan="5">Loading alerts…</td></tr></tbody></table></div></section>
<section class="panel"><div class="panel-head"><div><h2>Detection rules</h2><p>Approved tuning is applied by the triage HITL workflow; proposals are not executed as SPL.</p></div><a href="/services/saved/searches">Saved search API</a></div><div id="rules" class="rule-grid"><div class="empty">Loading rules…</div></div></section>
<footer class="footer">Splunk-Light is a lightweight REST/HEC compatibility service, not the official Splunk Web UI. Use <a href="/docs">OpenAPI docs</a> for ingestion, search, alert status, and approved rule write-back. Data refreshes automatically every 30 seconds.</footer>
</main><script>
const token=document.getElementById('token'),feedback=document.getElementById('feedback');
let loading=false;
function headers(){return token.value.trim()?{Authorization:'Splunk '+token.value.trim()}:{};}
async function getJson(url){const response=await fetch(url,{headers:headers()});let data={};try{data=await response.json();}catch(_){}if(!response.ok)throw new Error(data.detail||`Request failed (HTTP ${response.status})`);return data;}
function text(parent,tag,className,value){const node=document.createElement(tag);if(className)node.className=className;node.textContent=value??'—';parent.append(node);return node;}
function formatTime(value){if(!value)return'—';const date=new Date(value);return Number.isNaN(date.getTime())?value:date.toLocaleString();}
function emptyRow(body,message,columns){body.replaceChildren();const row=document.createElement('tr');const cell=text(row,'td','empty',message);cell.colSpan=columns;body.append(row);}
function renderEvents(data){
 const body=document.getElementById('events');body.replaceChildren();
 if(!data.events?.length){emptyRow(body,'No events match these filters. Try broadening the time window or removing a filter.',5);return;}
 for(const event of data.events){
  const row=document.createElement('tr');text(row,'td','',formatTime(event.time));text(row,'td','host',event.host||'—');
  text(row,'td','',`${event.source||'—'} · ${event.sourcetype||'—'}`);
  text(row,'td','',event.sender||[event.process_name,event.parent_process?`parent: ${event.parent_process}`:null].filter(Boolean).join(' · ')||'—');
  const cell=document.createElement('td'),details=document.createElement('details');details.className='event-details';text(details,'summary','',`Inspect event #${event.event_id}`);
  text(details,'pre','',JSON.stringify(event.event,null,2));cell.append(details);row.append(cell);body.append(row);
 }
}
function renderAlerts(items){
 const body=document.getElementById('alerts');body.replaceChildren();
 if(!items.length){emptyRow(body,'No alerts have been generated yet.',5);return;}
 for(const alert of items){
  const row=document.createElement('tr'),statusCell=document.createElement('td');
  text(statusCell,'span',`tag ${alert.status==='OPEN'?'open':'closed'}`,alert.status);row.append(statusCell);
  text(row,'td','',alert.rule_name);text(row,'td','host',alert.host||'—');text(row,'td','',formatTime(alert.created_at));
  const id=text(row,'td','mono',alert.alert_id);id.title=alert.alert_id;body.append(row);
 }
}
function renderRules(items){
 const root=document.getElementById('rules');root.replaceChildren();
 if(!items.length){text(root,'div','empty','No detection rules are configured.');return;}
 for(const rule of items){
  const card=document.createElement('article');card.className='rule-card';const heading=document.createElement('div');heading.className='rule-title';
  text(heading,'h3','',rule.name);text(heading,'span',`tag ${rule.enabled?'enabled':'disabled'}`,rule.enabled?'ENABLED':'DISABLED');card.append(heading);
  text(card,'p','',rule.description||'Deterministic detection rule.');
  const tuning=document.createElement('details');text(tuning,'summary','','View active tuning');text(tuning,'pre','rule-tuning',JSON.stringify({tuning:rule.tuning,proposed_condition:rule.proposed_condition,updated_at:rule.updated_at},null,2));card.append(tuning);root.append(card);
 }
}
async function loadDashboard(){
 if(loading)return;loading=true;document.getElementById('refresh').disabled=true;feedback.className='feedback';feedback.textContent='Loading SIEM data…';
 try{
  const form=new FormData(document.getElementById('filters'));const params=new URLSearchParams();
  for(const [key,value] of form.entries())if(value)params.set(key,value);
  params.set('limit','100');
  const [health,events,rules,alerts]=await Promise.all([
   fetch('/health').then(async response=>{if(!response.ok)throw new Error('Health check failed');return response.json();}),
   getJson('/api/events/search?'+params.toString()),getJson('/api/rules'),getJson('/api/alerts'),
  ]);
  const eventItems=events.events||[],ruleItems=rules.rules||[],alertItems=alerts.alerts||[];
  document.getElementById('eventCount').textContent=events.total??eventItems.length;
  document.getElementById('eventWindow').textContent=`Matching records · ${form.get('since_hours')}h window`;
  document.getElementById('openAlertCount').textContent=alertItems.filter(alert=>alert.status==='OPEN').length;
  document.getElementById('alertCount').textContent=alertItems.length;
  document.getElementById('ruleCount').textContent=ruleItems.filter(rule=>rule.enabled).length;
  renderEvents(events);renderAlerts(alertItems);renderRules(ruleItems);
  const state=document.getElementById('connectionState');state.className='state ok';state.lastElementChild.textContent=`${health.events??'SIEM'} events available`;
  document.getElementById('updated').textContent=`Updated ${new Date().toLocaleTimeString()}`;
  feedback.textContent='';
 }catch(error){
  feedback.textContent=`Could not load SIEM data: ${error.message}. Check the token and service health.`;feedback.className='feedback error';
  const state=document.getElementById('connectionState');state.className='state error';state.lastElementChild.textContent='API disconnected';
 }finally{loading=false;document.getElementById('refresh').disabled=false;}
}
document.getElementById('refresh').addEventListener('click',loadDashboard);
document.getElementById('filters').addEventListener('submit',event=>{event.preventDefault();loadDashboard();});
token.addEventListener('change',loadDashboard);
loadDashboard();setInterval(loadDashboard,30000);
</script></body></html>"""


@app.post("/services/collector/event", dependencies=[Depends(require_token)])
async def hec_event(request: Request):
    raw = await _read_limited_body(request)
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="HEC event must be valid JSON") from exc
    if not isinstance(payload, dict) or "event" not in payload:
        raise HTTPException(status_code=422, detail="HEC payload must be an object containing event")
    with _db() as connection:
        stored = _ingest(connection, payload)
    return {
        "text": "Success",
        "code": 0,
        "events_ingested": 1,
        "event_id": stored["event_id"],
        "alerts": stored["alerts"],
    }


@app.post("/services/collector/raw", dependencies=[Depends(require_token)])
async def hec_raw(request: Request):
    body = await _read_limited_body(request)
    if not body:
        raise HTTPException(status_code=400, detail="Raw event body is empty")
    text = body.decode("utf-8", errors="replace")
    payload = {
        "time": request.query_params.get("time"),
        "host": request.query_params.get("host", ""),
        "source": request.query_params.get("source", ""),
        "sourcetype": request.query_params.get("sourcetype", "raw"),
        "event": {"raw": text},
    }
    with _db() as connection:
        stored = _ingest(connection, payload)
    return {
        "text": "Success",
        "code": 0,
        "events_ingested": 1,
        "event_id": stored["event_id"],
        "alerts": stored["alerts"],
    }


@app.get("/api/rules", dependencies=[Depends(require_token)])
def list_rules():
    with _db() as connection:
        return {"rules": _rule_rows(connection)}


@app.get("/services/saved/searches", dependencies=[Depends(require_token)])
def saved_searches():
    with _db() as connection:
        rules = _rule_rows(connection)
    return {
        "entry": [
            {
                "name": rule["name"],
                "content": {
                    "search": f'index=main rule_name="{rule["name"]}"',
                    "disabled": 0 if rule["enabled"] else 1,
                    "description": rule["description"],
                },
            }
            for rule in rules
        ]
    }


@app.get("/api/events/search", dependencies=[Depends(require_token)])
def search_events(
    host: str | None = Query(default=None, max_length=255),
    sender: str | None = Query(default=None, max_length=320),
    process_name: str | None = Query(default=None, max_length=255),
    parent_process: str | None = Query(default=None, max_length=255),
    since_hours: int = Query(default=168, ge=1, le=8760),
    limit: int = Query(default=50, ge=1, le=MAX_SEARCH_LIMIT),
):
    cutoff = _iso(_utcnow() - timedelta(hours=since_hours))
    clauses = ["event_time >= ?"]
    params: list[Any] = [cutoff]
    for column, value, operator in (
        ("host", host, "="),
        ("sender", sender, "LIKE"),
        ("process_name", process_name, "LIKE"),
        ("parent_process", parent_process, "LIKE"),
    ):
        if value:
            clauses.append(f"{column} {operator} ?")
            params.append(value if operator == "=" else f"%{value}%")
    where = " AND ".join(clauses)
    with _db() as connection:
        total = connection.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
        rows = connection.execute(
            f"SELECT * FROM events WHERE {where} ORDER BY event_time DESC LIMIT ?",
            [*params, limit],
        ).fetchall()
        rules = _rule_rows(connection)
    events = [
        {
            "event_id": row["id"],
            "time": row["event_time"],
            "host": row["host"],
            "source": row["source"],
            "sourcetype": row["sourcetype"],
            "sender": row["sender"],
            "process_name": row["process_name"],
            "parent_process": row["parent_process"],
            "event": json.loads(row["event_json"]),
        }
        for row in rows
    ]
    return {"total": total, "events": events, "active_rules": rules}


@app.get("/api/alerts", dependencies=[Depends(require_token)])
def list_alerts(status: str | None = None):
    with _db() as connection:
        if status:
            rows = connection.execute(
                """SELECT a.*, e.host FROM alerts a JOIN events e ON e.id=a.event_id
                   WHERE a.status=? ORDER BY a.created_at DESC LIMIT 100""",
                (status,),
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT a.*, e.host FROM alerts a JOIN events e ON e.id=a.event_id
                   ORDER BY a.created_at DESC LIMIT 100"""
            ).fetchall()
    return {
        "alerts": [
            {
                "alert_id": row["alert_id"],
                "event_id": row["event_id"],
                "rule_name": row["rule_name"],
                "status": row["status"],
                "host": row["host"],
                "details": json.loads(row["details_json"]),
                "created_at": row["created_at"],
                "closed_at": row["closed_at"],
            }
            for row in rows
        ]
    }


def _apply_tuning(rule_name: str, current: dict[str, Any], proposed: str) -> tuple[dict[str, Any], bool]:
    updated = json.loads(json.dumps(current))
    normalized = proposed.lower()
    if rule_name == PROCESS_RULE and "svchost.exe" in normalized and "-k wsappx" in normalized:
        exclusion = {"process_name": "svchost.exe", "command_line_contains": "-k wsappx"}
        if exclusion not in updated.setdefault("exclusions", []):
            updated["exclusions"].append(exclusion)
        return updated, True
    if rule_name == EMAIL_RULE:
        supported = [
            field for field in ("has_link", "has_attachment", "spf_dmarc_fail")
            if field in normalized
        ]
        if supported:
            updated["required_any"] = supported
            return updated, True
    return updated, False


@app.post("/api/rules/{rule_name}/tune", dependencies=[Depends(require_token)])
def tune_rule(rule_name: str, payload: TuneRequest):
    with _db() as connection:
        row = connection.execute("SELECT * FROM rules WHERE rule_name=?", (rule_name,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        if payload.decision != "approved_all":
            details = {
                "decision": payload.decision,
                "case_id": payload.case_id,
                "result": "no_change",
            }
            _record_audit(connection, "rule_tuning_rejected", rule_name, payload.reviewer, details)
            return {"status": "SKIPPED_VERDICT_ONLY", "rule": rule_name, "changed": False}
        current = json.loads(row["tuning_json"])
        updated, changed = _apply_tuning(rule_name, current, payload.proposed_condition)
        if changed:
            connection.execute(
                """UPDATE rules SET tuning_json=?, proposed_condition=?, updated_at=? WHERE rule_name=?""",
                (json.dumps(updated), payload.proposed_condition, _iso(), rule_name),
            )
        details = {
            "decision": payload.decision,
            "case_id": payload.case_id,
            "proposed_condition": payload.proposed_condition,
            "effective_change": changed,
            "tuning": updated,
            "analyst_notes": payload.analyst_notes,
        }
        _record_audit(connection, "rule_tuned" if changed else "rule_tuning_unsupported", rule_name, payload.reviewer, details)
        return {
            "status": "UPDATED" if changed else "NO_SUPPORTED_CHANGE",
            "rule": rule_name,
            "changed": changed,
            "tuning": updated,
            "updated_at": _iso() if changed else row["updated_at"],
        }


@app.post("/api/alerts/{alert_id}/close", dependencies=[Depends(require_token)])
def close_alert(alert_id: str, payload: CloseAlertRequest):
    with _db() as connection:
        row = connection.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        if payload.decision != "approved_all":
            _record_audit(
                connection,
                "alert_close_rejected",
                alert_id,
                payload.reviewer,
                {"decision": payload.decision, "case_id": payload.case_id},
            )
            return {"status": "SKIPPED_VERDICT_ONLY", "alert_id": alert_id}
        if row["status"] != "OPEN":
            raise HTTPException(status_code=409, detail="Alert is already closed or escalated")
        closed_at = _iso()
        connection.execute(
            "UPDATE alerts SET status=?, closed_at=? WHERE alert_id=?",
            (payload.status, closed_at, alert_id),
        )
        _record_audit(
            connection,
            "alert_status_updated",
            alert_id,
            payload.reviewer,
            {
                "status": payload.status,
                "decision": payload.decision,
                "case_id": payload.case_id,
                "analyst_notes": payload.analyst_notes,
            },
        )
    return {"status": payload.status, "alert_id": alert_id, "closed_at": closed_at}


@app.get("/api/audit", dependencies=[Depends(require_token)])
def list_audit(limit: int = Query(default=50, ge=1, le=MAX_SEARCH_LIMIT)):
    with _db() as connection:
        rows = connection.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return {
        "audit": [
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "action": row["action"],
                "target": row["target"],
                "actor": row["actor"],
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]
    }


def _normalize_alert(alert_id: str, rule_name: str, event: dict[str, Any], timestamp: str) -> dict[str, Any]:
    datasource = "email" if rule_name == EMAIL_RULE else "sysmon"
    details = dict(event) if isinstance(event, dict) else {"content": str(event)}
    details["alert_id"] = alert_id
    details.setdefault("host.name", _text(_first(event, "host.name", "host"), 255))
    details.setdefault("sender", _text(_first(event, "sender", "email.sender", "from"), 320))
    details.setdefault("recipient", _text(_first(event, "recipient", "email.recipient", "to"), 320))
    details.setdefault("subject", _text(_first(event, "subject", "email.subject"), 500))
    details.setdefault("process.name", _text(_first(event, "process.name", "process_name"), 255))
    details.setdefault("process.parent.name", _text(_first(event, "process.parent.name", "parent_process"), 255))
    details.setdefault("process.command_line", _text(_first(event, "process.command_line", "command_line"), 2000))
    return {
        "datasource": datasource,
        "timestamp": timestamp,
        "rule_name": rule_name,
        "details": details,
    }


@app.post("/api/forward-alert/{alert_id}", dependencies=[Depends(require_token)])
async def forward_alert(alert_id: str):
    with _db() as connection:
        row = connection.execute(
            """SELECT a.*, e.event_time, e.event_json FROM alerts a
               JOIN events e ON e.id=a.event_id WHERE a.alert_id=?""",
            (alert_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert_payload = _normalize_alert(
        alert_id,
        row["rule_name"],
        json.loads(row["event_json"]),
        row["event_time"],
    )
    try:
        async with httpx.AsyncClient(
            timeout=TRIAGE_FORWARD_TIMEOUT_SECONDS,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            response = await client.post(TRIAGE_AGENT_URL, json=alert_payload)
            response.raise_for_status()
            result = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"Triage forward failed: {type(exc).__name__}") from exc
    with _db() as connection:
        _record_audit(
            connection,
            "alert_forwarded",
            alert_id,
            "splunk-light",
            {"triage_case_id": result.get("case_id"), "status_code": response.status_code},
        )
    return {"status": "forwarded", "alert_id": alert_id, "triage": result}
