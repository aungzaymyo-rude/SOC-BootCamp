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
from pydantic import BaseModel, Field

DB_PATH = Path(os.getenv("SPLUNK_DB_PATH", "data/splunk_events.db"))
MAX_EVENT_BYTES = 128 * 1024
MAX_HEC_BODY_BYTES = 512 * 1024
MAX_SEARCH_LIMIT = 100
MAX_TRIAGE_EVENTS = 25
TRIAGE_AGENT_URL = os.getenv("TRIAGE_AGENT_URL", "http://triage-agent:8000/triage")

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
        async with httpx.AsyncClient(timeout=35, follow_redirects=False, trust_env=False) as client:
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
