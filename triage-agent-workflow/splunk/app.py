from __future__ import annotations

import asyncio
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
MAX_UPLOAD_BODY_BYTES = 5 * 1024 * 1024
MAX_UPLOAD_EVENTS = 500
MAX_SEARCH_LIMIT = 100
MAX_TRIAGE_EVENTS = 25
TRIAGE_AGENT_URL = os.getenv("TRIAGE_AGENT_URL", "http://triage-agent:8000/triage")
TRIAGE_FORWARD_TIMEOUT_SECONDS = max(
    10.0, min(600.0, float(os.getenv("TRIAGE_FORWARD_TIMEOUT_SECONDS", "480")))
)
AUTO_FORWARD_INTERVAL_SECONDS = max(
    1.0, min(60.0, float(os.getenv("AUTO_FORWARD_INTERVAL_SECONDS", "5")))
)
_FORWARD_WAKE_EVENT: asyncio.Event | None = None
_FORWARD_TASK: asyncio.Task[None] | None = None

EMAIL_RULE = "External Sender + Unusual TLD"
PROCESS_RULE = "Uncommon Parent-Child Process Relationship"
ENCODED_PS_RULE = "Encoded or Obfuscated PowerShell Execution"
LOLBIN_RULE = "LOLBin Suspicious Execution"
LSASS_ACCESS_RULE = "LSASS Memory Access (Credential Dumping)"
REMOTE_THREAD_RULE = "Suspicious CreateRemoteThread Injection"
PS_SCRIPTBLOCK_RULE = "Suspicious PowerShell ScriptBlock Execution"
SCHTASK_RULE = "Scheduled Task Creation"
SERVICE_INSTALL_RULE = "New Windows Service Installed"
RECON_RULE = "Discovery & Recon Command Execution"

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
    ("mshta.exe", "powershell.exe"),
    ("mshta.exe", "cmd.exe"),
    ("control.exe", "powershell.exe"),
    ("wmiprvse.exe", "powershell.exe"),
    ("wmiprvse.exe", "cmd.exe"),
    ("powershell.exe", "rundll32.exe"),
    ("powershell.exe", "mshta.exe"),
    ("powershell.exe", "regsvr32.exe"),
    ("cmd.exe", "mshta.exe"),
    ("cmd.exe", "bitsadmin.exe"),
    ("cmd.exe", "certutil.exe"),
    ("cmd.exe", "regsvr32.exe"),
}
LSASS_SUSPICIOUS_ACCESS = {
    "0x1010", "0x1038", "0x1410", "0x1438", "0x143a",
    "0x1f0fff", "0x1f1fff", "0x1f2fff", "0x1f3fff", "0x1fffff",
}
LSASS_BENIGN_SOURCES = {
    "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe",
    "smss.exe", "services.exe", "msmpeng.exe", "taskmgr.exe",
}
REMOTE_THREAD_BENIGN_SOURCES = {
    "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe",
    "services.exe", "svchost.exe", "smss.exe",
}
ENCODED_PS_RE = re.compile(
    r"(?:^|\s)-(?:enc|encodedcommand|ec)\s+[a-z0-9+/=]{8,}|"
    r"(?:^|\s)-e\s+[a-z0-9+/=]{24,}|"
    r"frombase64string|(?:\b(?:iex|invoke-expression)\b.*(?:downloadstring|webclient|http))|"
    r"(?:-(?:w|windowstyle)\s+hidden.*-(?:ep|exec|executionpolicy)\s+bypass)|"
    r"(?:-(?:ep|exec|executionpolicy)\s+bypass.*-(?:w|windowstyle)\s+hidden)",
    re.I,
)
LOLBIN_CMD_RULES = (
    ("certutil.exe", re.compile(r"(?:-urlcache|-decode|-verifyctl|http://|https://)", re.I)),
    ("bitsadmin.exe", re.compile(r"(?:/transfer|/download|/create)", re.I)),
    ("mshta.exe", re.compile(r"(?:http://|https://|javascript:|vbscript:|\.hta)", re.I)),
    ("regsvr32.exe", re.compile(r"(?:/i:http|/u\s+/n|scrobj\.dll)", re.I)),
    ("rundll32.exe", re.compile(r"(?:comsvcs\.dll|minidump|javascript:|http://|https://)", re.I)),
    ("installutil.exe", re.compile(r"(?:/logfile=|/u\s|\.dll|\.exe)", re.I)),
    ("wmic.exe", re.compile(r"(?:process\s+call\s+create|/format:http|shadowcopy\s+delete)", re.I)),
)
PS_SCRIPTBLOCK_RE = re.compile(
    r"(?:amsiutils|amsiinitfailed|invoke-mimikatz|sekurlsa|comsvcs\.dll|minidump|"
    r"virtualalloc|reflectivepe|frombase64string|net\.webclient|downloadstring|"
    r"downloadfile|add-mppreference.*exclusion|set-mppreference.*disablerealtimemonitoring)",
    re.I,
)
RECON_CMD_RE = re.compile(
    r"(?:\bwhoami\s+/(?:all|priv|groups)\b|\bnltest\s+/(?:dclist|domain_trusts)\b|"
    r"\bnet1?\s+(?:user|group|localgroup)\b.*/domain|\bdsquery\b|\bklist\b|"
    r"\bsharphound\b|\bbloodhound\b)",
    re.I,
)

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
    empty = {"required_any": [], "exclusions": []}
    return [
        (EMAIL_RULE, "Inbound external email sender using an uncommon top-level domain.", empty),
        (PROCESS_RULE, "Process creation (EventID 1 / 4688) with an uncommon or suspicious parent-child relationship.", empty),
        (ENCODED_PS_RULE, "PowerShell launched with Base64-encoded commands, IEX/download cradle, or hidden bypass flags.", empty),
        (LOLBIN_RULE, "Living-off-the-land binary (certutil, bitsadmin, mshta, regsvr32, rundll32, installutil, wmic) with suspicious arguments.", empty),
        (LSASS_ACCESS_RULE, "Sysmon EventID 10 ProcessAccess targeting lsass.exe with credential-read GrantedAccess mask.", empty),
        (REMOTE_THREAD_RULE, "Sysmon EventID 8 CreateRemoteThread from an uncommon source process or targeting sensitive binaries.", empty),
        (PS_SCRIPTBLOCK_RULE, "PowerShell EventID 4104 ScriptBlock containing AMSI bypass, download cradle, injection, or credential-dumping keywords.", empty),
        (SCHTASK_RULE, "Scheduled task created via Security EventID 4698 or schtasks.exe /create.", empty),
        (SERVICE_INSTALL_RULE, "New Windows service installed (System EventID 7045 or Security EventID 4697).", empty),
        (RECON_RULE, "Active Directory / host discovery commands (whoami /all, nltest, net /domain, dsquery, klist, SharpHound).", empty),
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
                closed_at TEXT NOT NULL DEFAULT '',
                forward_status TEXT NOT NULL DEFAULT 'PENDING',
                triage_case_id TEXT NOT NULL DEFAULT '',
                forwarded_at TEXT NOT NULL DEFAULT '',
                forward_error TEXT NOT NULL DEFAULT ''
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
        existing_alert_cols = {
            row["name"] for row in connection.execute("PRAGMA table_info(alerts)").fetchall()
        }
        for col_name, col_def in (
            ("forward_status", "TEXT NOT NULL DEFAULT 'PENDING'"),
            ("triage_case_id", "TEXT NOT NULL DEFAULT ''"),
            ("forwarded_at", "TEXT NOT NULL DEFAULT ''"),
            ("forward_error", "TEXT NOT NULL DEFAULT ''"),
        ):
            if col_name not in existing_alert_cols:
                connection.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def}")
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


def _event_host(payload: dict[str, Any], event: dict[str, Any]) -> str:
    # Prefer actual endpoint hostname (Hostname/Computer/winlog.computer_name/host.name)
    # over WEC/log-collector payload["host"] (e.g. wec.internal.cloudapp.net).
    endpoint = _first(event, "Hostname", "Computer", "winlog.computer_name", "host.name", "host.hostname")
    if isinstance(endpoint, dict):
        endpoint = endpoint.get("name") or endpoint.get("hostname") or ""
    if endpoint:
        return _text(endpoint, 255)
    ev_host = event.get("host")
    if isinstance(ev_host, dict):
        ev_host = ev_host.get("name") or ev_host.get("hostname") or ""
    return _text(ev_host or payload.get("host") or "", 255)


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
    process_name = _basename(_first(
        event, "process.name", "process_name", "Image", "NewProcessName",
        "winlog.event_data.Image", "winlog.event_data.NewProcessName",
    ))
    parent = _basename(_first(
        event, "process.parent.name", "parent_process", "ParentImage", "ParentProcessName",
        "winlog.event_data.ParentImage", "winlog.event_data.ParentProcessName",
    ))
    return {
        "host": _event_host(payload, event),
        "source": _text(payload.get("source") or _first(event, "SourceName", "Channel", "winlog.channel", "winlog.provider_name"), 255),
        "sourcetype": _text(payload.get("sourcetype") or _first(event, "Channel", "winlog.channel", "SourceName"), 255),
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
    exclusions = tuning.get("exclusions") or []
    if not exclusions:
        return True
    process_name = _basename(_first(event, "process.name", "process_name", "Image", "NewProcessName", "winlog.event_data.Image"))
    parent_name = _basename(_first(event, "process.parent.name", "parent_process", "ParentImage", "ParentProcessName"))
    source_image = _basename(_first(event, "SourceImage", "winlog.event_data.SourceImage"))
    target_image = _basename(_first(event, "TargetImage", "winlog.event_data.TargetImage"))
    command = _text(_first(event, "process.command_line", "command_line", "CommandLine", "ProcessCommandLine", "winlog.event_data.CommandLine", "ScriptBlockText"), 4000).lower()
    host = _text(_first(event, "Hostname", "Computer", "winlog.computer_name", "host.name", "host"), 255).lower()
    user = _text(_first(event, "user.name", "user", "User", "SubjectUserName", "TargetUserName"), 255).lower()
    sender = _text(_first(event, "sender", "email.sender", "from"), 320).lower()
    for ex in exclusions:
        if not isinstance(ex, dict) or not ex:
            continue
        matched = True
        if ex.get("process_name") and process_name != str(ex["process_name"]).lower():
            matched = False
        if ex.get("parent_process") and parent_name != str(ex["parent_process"]).lower():
            matched = False
        if ex.get("source_image") and source_image != str(ex["source_image"]).lower():
            matched = False
        if ex.get("target_image") and target_image != str(ex["target_image"]).lower():
            matched = False
        if ex.get("command_line_contains") and str(ex["command_line_contains"]).lower() not in command:
            matched = False
        if ex.get("host") and str(ex["host"]).lower() not in host:
            matched = False
        if ex.get("user") and str(ex["user"]).lower() not in user:
            matched = False
        if ex.get("sender") and str(ex["sender"]).lower() not in sender:
            matched = False
        if matched:
            return False
    return True


def _get_event_code(event: dict[str, Any]) -> str:
    val = _first(event, "EventCode", "EventID", "event.code", "event_code", "winlog.event_id")
    return str(val).strip() if val not in (None, "") else ""


def _detection_matches(rule_name: str, payload: dict[str, Any], columns: dict[str, str]) -> bool:
    event = payload.get("event")
    if not isinstance(event, dict):
        event = {}
    if rule_name == EMAIL_RULE:
        sender = columns["sender"]
        return bool(sender and _is_external_sender(event, sender) and _unusual_tld(sender))

    event_code = _get_event_code(event)
    parent = columns["parent_process"]
    child = columns["process_name"]
    cmd = _text(_first(
        event, "process.command_line", "command_line", "CommandLine",
        "ProcessCommandLine", "winlog.event_data.CommandLine", "winlog.event_data.ProcessCommandLine",
    ), 4000)
    is_proc_create = event_code in {"1", "4688"}

    if rule_name == PROCESS_RULE:
        # Strictly process creation (EventID 1 / 4688) to avoid 100% FP floods on EventID 7/11/12/13 svchost rows.
        if not is_proc_create or not child:
            return False
        return (parent, child) in SUSPICIOUS_PARENT_CHILD or (
            child == "svchost.exe" and bool(parent) and parent != "services.exe"
        )

    if rule_name == ENCODED_PS_RULE:
        if not is_proc_create or child not in {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}:
            return False
        return bool(ENCODED_PS_RE.search(cmd))

    if rule_name == LOLBIN_RULE:
        if not is_proc_create or not child:
            return False
        for bin_name, pattern in LOLBIN_CMD_RULES:
            if child == bin_name and pattern.search(cmd):
                return True
        return False

    if rule_name == LSASS_ACCESS_RULE:
        if event_code != "10":
            return False
        target = _basename(_first(event, "TargetImage", "winlog.event_data.TargetImage"))
        if target != "lsass.exe":
            return False
        src = _basename(_first(event, "SourceImage", "winlog.event_data.SourceImage"))
        if src in LSASS_BENIGN_SOURCES:
            return False
        access = str(_first(event, "GrantedAccess", "winlog.event_data.GrantedAccess")).strip().lower()
        return access in LSASS_SUSPICIOUS_ACCESS

    if rule_name == REMOTE_THREAD_RULE:
        if event_code != "8":
            return False
        src = _basename(_first(event, "SourceImage", "winlog.event_data.SourceImage"))
        target = _basename(_first(event, "TargetImage", "winlog.event_data.TargetImage"))
        if not src or src in REMOTE_THREAD_BENIGN_SOURCES:
            return False
        return bool(target)

    if rule_name == PS_SCRIPTBLOCK_RULE:
        if event_code != "4104":
            return False
        sb = _text(_first(event, "ScriptBlockText", "winlog.event_data.ScriptBlockText", "Message"), 8000)
        return bool(PS_SCRIPTBLOCK_RE.search(sb))

    if rule_name == SCHTASK_RULE:
        if event_code == "4698":
            return True
        return is_proc_create and child == "schtasks.exe" and "/create" in cmd.lower()

    if rule_name == SERVICE_INSTALL_RULE:
        return event_code in {"7045", "4697"}

    if rule_name == RECON_RULE:
        if not is_proc_create or not cmd:
            return False
        return bool(RECON_CMD_RE.search(cmd))

    return False


def _ingest(connection: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    event = payload.get("event")
    serialized = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    if len(serialized.encode("utf-8")) > MAX_EVENT_BYTES:
        raise HTTPException(status_code=413, detail=f"Event exceeds {MAX_EVENT_BYTES} byte limit")
    columns = _extract_columns(payload)
    event_time_iso = _event_time(payload.get("time"))
    cursor = connection.execute(
        """INSERT INTO events
           (event_time, host, source, sourcetype, sender, process_name, parent_process, event_json, ingested_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            event_time_iso,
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
    ev_dict = event if isinstance(event, dict) else {}
    cmd_sig = _text(_first(ev_dict, "process.command_line", "command_line", "CommandLine", "ProcessCommandLine"), 120).lower()
    time_bucket = event_time_iso[:16]  # minute bucket to dedup simultaneous EventID 1 + 4688
    for row in connection.execute("SELECT * FROM rules WHERE enabled=1"):
        tuning = json.loads(row["tuning_json"])
        if _detection_matches(row["rule_name"], payload, columns) and _match_tuning(
            row["rule_name"], ev_dict, tuning
        ):
            # Dedup simultaneous Sysmon 1 + Security 4688 alerts for the same execution
            if _get_event_code(ev_dict) in {"1", "4688"} and columns["process_name"]:
                existing = connection.execute(
                    """SELECT a.details_json FROM alerts a JOIN events e ON e.id=a.event_id
                       WHERE a.rule_name=? AND a.status='OPEN' AND e.host=? AND e.process_name=?
                         AND substr(e.event_time, 1, 16)=?
                       LIMIT 10""",
                    (row["rule_name"], columns["host"], columns["process_name"], time_bucket),
                ).fetchall()
                if any((json.loads(r["details_json"]).get("cmd_sig") or "") == cmd_sig for r in existing):
                    continue
            alert_id = str(uuid.uuid4())
            details = {
                "event_id": event_id,
                "host": columns["host"],
                "sender": columns["sender"],
                "process_name": columns["process_name"],
                "parent_process": columns["parent_process"],
                "cmd_sig": cmd_sig,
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


async def _read_limited_body(request: Request, max_bytes: int = MAX_HEC_BODY_BYTES) -> bytes:
    content_length = request.headers.get("content-length", "")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(status_code=413, detail="Request exceeds body size limit")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc
    chunks = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            raise HTTPException(status_code=413, detail="Request exceeds body size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _auto_forward_enabled() -> bool:
    return os.getenv("AUTO_FORWARD_ALERTS", "false").strip().lower() in {"1", "true", "yes"}


def _triage_enqueue_url() -> str:
    explicit = os.getenv("TRIAGE_ENQUEUE_URL", "").strip()
    if explicit:
        return explicit.rstrip("/")
    base = TRIAGE_AGENT_URL.strip().rstrip("/")
    if base.endswith("/triage"):
        return f"{base}/enqueue"
    return base


def _notify_forwarder() -> None:
    if _FORWARD_WAKE_EVENT is not None:
        _FORWARD_WAKE_EVENT.set()


def _parse_upload_payload(raw: bytes) -> list[dict[str, Any]]:
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Uploaded dataset is empty")

    items: list[Any]
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, dict):
            if isinstance(parsed.get("events"), list) and "event" not in parsed:
                items = parsed["events"]
            else:
                items = [parsed]
        else:
            raise HTTPException(status_code=422, detail="Dataset JSON must be an object or array")
    except json.JSONDecodeError:
        items = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                items.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid JSON/NDJSON at line {idx}: {exc.msg}",
                ) from exc

    if not items:
        raise HTTPException(status_code=400, detail="No events found in uploaded dataset")
    if len(items) > MAX_UPLOAD_EVENTS:
        raise HTTPException(
            status_code=413,
            detail=f"Upload contains {len(items)} events; maximum is {MAX_UPLOAD_EVENTS} per request",
        )

    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise HTTPException(status_code=422, detail=f"Event #{idx} must be a JSON object")
        if "event" in item:
            normalized.append(item)
        else:
            ds = str(_first(item, "datasource", "category", "event_type") or "").lower()
            sourcetype = str(item.get("sourcetype") or _first(item, "Channel", "SourceName") or ds or "json")
            host = str(_first(item, "host.name", "host", "Computer", "Hostname") or "")
            source = str(item.get("source") or _first(item, "SourceName", "Channel") or "upload")
            normalized.append(
                {
                    "time": item.get("time") or item.get("timestamp") or item.get("@timestamp") or item.get("EventTime"),
                    "host": host,
                    "source": source,
                    "sourcetype": sourcetype,
                    "event": item,
                }
            )
    return normalized


async def _forward_alert_to_triage(
    alert_id: str,
    rule_name: str,
    event_json: str,
    event_time: str,
    *,
    async_mode: bool,
    actor: str = "splunk-light",
) -> dict[str, Any]:
    alert_payload = _normalize_alert(
        alert_id,
        rule_name,
        json.loads(event_json),
        event_time,
    )
    target_url = _triage_enqueue_url() if async_mode else TRIAGE_AGENT_URL
    timeout = 15.0 if async_mode else TRIAGE_FORWARD_TIMEOUT_SECONDS
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        response = await client.post(target_url, json=alert_payload)
        response.raise_for_status()
        result = response.json()
    case_id = str(result.get("case_id") or "")
    now = _iso()
    with _db() as connection:
        connection.execute(
            """UPDATE alerts
               SET forward_status='FORWARDED', triage_case_id=?, forwarded_at=?, forward_error=''
               WHERE alert_id=?""",
            (case_id, now, alert_id),
        )
        _record_audit(
            connection,
            "alert_auto_forwarded" if async_mode else "alert_forwarded",
            alert_id,
            actor,
            {"triage_case_id": case_id, "status_code": response.status_code, "async": async_mode},
        )
    return result


async def _forward_pending_alerts(*, include_already_forwarded: bool = False) -> dict[str, Any]:
    with _db() as connection:
        if include_already_forwarded:
            rows = connection.execute(
                """SELECT a.alert_id, a.rule_name, e.event_time, e.event_json
                   FROM alerts a JOIN events e ON e.id=a.event_id
                   WHERE a.status='OPEN'
                   ORDER BY a.created_at ASC LIMIT 100"""
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT a.alert_id, a.rule_name, e.event_time, e.event_json
                   FROM alerts a JOIN events e ON e.id=a.event_id
                   WHERE a.status='OPEN' AND a.forward_status IN ('PENDING', 'FAILED')
                   ORDER BY a.created_at ASC LIMIT 25"""
            ).fetchall()
    forwarded: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []
    for row in rows:
        alert_id = row["alert_id"]
        try:
            result = await _forward_alert_to_triage(
                alert_id,
                row["rule_name"],
                row["event_json"],
                row["event_time"],
                async_mode=True,
                actor="splunk-auto-forwarder",
            )
            forwarded.append({"alert_id": alert_id, "case_id": str(result.get("case_id") or "")})
        except (httpx.HTTPError, ValueError) as exc:
            err = f"{type(exc).__name__}: {str(exc)[:200]}"
            with _db() as connection:
                connection.execute(
                    "UPDATE alerts SET forward_status='FAILED', forward_error=? WHERE alert_id=?",
                    (err, alert_id),
                )
            failed.append({"alert_id": alert_id, "error": err})
    return {"forwarded": forwarded, "failed": failed}


async def _auto_forward_loop() -> None:
    global _FORWARD_WAKE_EVENT
    _FORWARD_WAKE_EVENT = asyncio.Event()
    while True:
        try:
            if _auto_forward_enabled():
                await _forward_pending_alerts(include_already_forwarded=False)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        _FORWARD_WAKE_EVENT.clear()
        try:
            await asyncio.wait_for(_FORWARD_WAKE_EVENT.wait(), timeout=AUTO_FORWARD_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            continue


RULE_METADATA: dict[str, dict[str, str]] = {
    EMAIL_RULE: {"rule_id": "SOC-RULE-001", "severity": "MEDIUM", "datasource": "email", "mitre_tactic": "Initial Access", "mitre_technique": "T1566 - Phishing", "author": "SOC BootCamp"},
    PROCESS_RULE: {"rule_id": "SOC-RULE-002", "severity": "HIGH", "datasource": "sysmon", "mitre_tactic": "Execution", "mitre_technique": "T1059 / T1204", "author": "SOC BootCamp"},
    ENCODED_PS_RULE: {"rule_id": "SOC-RULE-003", "severity": "HIGH", "datasource": "sysmon", "mitre_tactic": "Execution", "mitre_technique": "T1059.001 - PowerShell", "author": "SOC BootCamp"},
    LOLBIN_RULE: {"rule_id": "SOC-RULE-004", "severity": "HIGH", "datasource": "sysmon", "mitre_tactic": "Defense Evasion", "mitre_technique": "T1218 / T1105", "author": "SOC BootCamp"},
    LSASS_ACCESS_RULE: {"rule_id": "SOC-RULE-005", "severity": "CRITICAL", "datasource": "sysmon", "mitre_tactic": "Credential Access", "mitre_technique": "T1003.001 - LSASS Memory", "author": "SOC BootCamp"},
    REMOTE_THREAD_RULE: {"rule_id": "SOC-RULE-006", "severity": "HIGH", "datasource": "defense_evasion", "mitre_tactic": "Defense Evasion", "mitre_technique": "T1055 - Process Injection", "author": "SOC BootCamp"},
    PS_SCRIPTBLOCK_RULE: {"rule_id": "SOC-RULE-007", "severity": "HIGH", "datasource": "powershell", "mitre_tactic": "Execution", "mitre_technique": "T1059.001 - ScriptBlock", "author": "SOC BootCamp"},
    SCHTASK_RULE: {"rule_id": "SOC-RULE-008", "severity": "MEDIUM", "datasource": "security", "mitre_tactic": "Persistence", "mitre_technique": "T1053.005 - Scheduled Task", "author": "SOC BootCamp"},
    SERVICE_INSTALL_RULE: {"rule_id": "SOC-RULE-009", "severity": "MEDIUM", "datasource": "system", "mitre_tactic": "Persistence", "mitre_technique": "T1543.003 - Windows Service", "author": "SOC BootCamp"},
    RECON_RULE: {"rule_id": "SOC-RULE-010", "severity": "LOW", "datasource": "sysmon", "mitre_tactic": "Discovery", "mitre_technique": "T1087 / T1016 / T1033", "author": "SOC BootCamp"},
}


def _render_rule_spl(rule_name: str, tuning: dict[str, Any]) -> str:
    if rule_name == EMAIL_RULE:
        common = ",".join(f'"{t}"' for t in sorted(COMMON_TLDS))
        lines = [
            'index=main sourcetype="email" (direction="inbound" OR external_sender="true")',
            '| eval sender_tld=lower(mvindex(split(coalesce(sender, \'email.sender\', from), "."), -1))',
            f"| where isnotnull(sender_tld) AND NOT sender_tld IN ({common})",
        ]
        req = tuning.get("required_any") or []
        if req:
            clauses = []
            if "has_link" in req:
                clauses.append('(has_link="true" OR url_count>0)')
            if "has_attachment" in req:
                clauses.append('(has_attachment="true" OR attachment_count>0)')
            if "spf_dmarc_fail" in req:
                clauses.append('match(lower(coalesce(auth_result, authentication_results, "")), "(spf|dmarc)=(fail|softfail)")')
            if clauses:
                lines.append("`comment(\"HITL-approved tuning\")`")
                lines.append("| where " + " OR ".join(clauses))
        lines.append("| table _time host sender recipient subject has_link has_attachment auth_result")
        return "\n".join(lines)

    if rule_name == PROCESS_RULE:
        lines = [
            'index=main (sourcetype="*sysmon*" OR EventCode=1 OR EventID=1)',
            '| eval proc=lower(mvindex(split(replace(coalesce(\'process.name\', Image, NewProcessName, ""), "\\\\\\\\", "/"), "/"), -1))',
            '| eval parent=lower(mvindex(split(replace(coalesce(\'process.parent.name\', ParentImage, ParentProcessName, ""), "\\\\\\\\", "/"), "/"), -1))',
            '| eval cmd=lower(coalesce(\'process.command_line\', CommandLine, ""))',
            "| where (",
            '    (parent="winword.exe" AND proc IN ("powershell.exe","cmd.exe")) OR',
            '    (parent="excel.exe" AND proc IN ("powershell.exe","cmd.exe")) OR',
            '    (parent="outlook.exe" AND proc IN ("powershell.exe","cmd.exe")) OR',
            '    (parent IN ("wscript.exe","cscript.exe") AND proc="powershell.exe") OR',
            '    (parent="powershell.exe" AND proc="rundll32.exe") OR',
            '    (proc="svchost.exe" AND parent!="services.exe")',
            "  )",
        ]
        exclusions = tuning.get("exclusions") or []
        if exclusions:
            lines.append("`comment(\"HITL-approved exclusions\")`")
            for ex in exclusions:
                p = str(ex.get("process_name", "")).lower().replace('"', '\\"')
                c = str(ex.get("command_line_contains", "")).lower().replace('"', '\\"')
                lines.append(f'| where NOT (proc="{p}" AND like(cmd, "%{c}%"))')
        lines.append("| table _time host parent proc cmd")
        return "\n".join(lines)

    spl_templates = {
        ENCODED_PS_RULE: 'index=main EventID IN (1,4688) proc IN ("powershell.exe","pwsh.exe")\n| where match(cmd, "(?i)(-enc|-encodedcommand|frombase64string|downloadstring|-w\\\\s+hidden)")\n| table _time host parent proc cmd',
        LOLBIN_RULE: 'index=main EventID IN (1,4688) proc IN ("certutil.exe","bitsadmin.exe","mshta.exe","regsvr32.exe","rundll32.exe","installutil.exe","wmic.exe")\n| where match(cmd, "(?i)(urlcache|transfer|comsvcs|minidump|javascript:|vbscript:|scrobj|http://|https://)")\n| table _time host parent proc cmd',
        LSASS_ACCESS_RULE: 'index=main EventID=10 TargetImage="*\\\\lsass.exe"\n| where NOT SourceImage IN ("*\\\\csrss.exe","*\\\\wininit.exe","*\\\\lsass.exe","*\\\\msmpeng.exe")\n| where GrantedAccess IN ("0x1010","0x1038","0x1410","0x1438","0x143a","0x1f0fff","0x1fffff")\n| table _time host SourceImage TargetImage GrantedAccess',
        REMOTE_THREAD_RULE: 'index=main EventID=8\n| where NOT SourceImage IN ("*\\\\csrss.exe","*\\\\wininit.exe","*\\\\winlogon.exe","*\\\\lsass.exe","*\\\\services.exe","*\\\\svchost.exe")\n| table _time host SourceImage TargetImage',
        PS_SCRIPTBLOCK_RULE: 'index=main EventID=4104\n| where match(ScriptBlockText, "(?i)(amsiutils|amsiinitfailed|invoke-mimikatz|comsvcs|minidump|virtualalloc|frombase64string|downloadstring)")\n| table _time host ScriptBlockText',
        SCHTASK_RULE: 'index=main (EventID=4698 OR (EventID IN (1,4688) proc="schtasks.exe" cmd="*/create*"))\n| table _time host proc cmd',
        SERVICE_INSTALL_RULE: 'index=main EventID IN (7045,4697)\n| table _time host ServiceName ImagePath',
        RECON_RULE: 'index=main EventID IN (1,4688)\n| where match(cmd, "(?i)(whoami\\\\s+/(all|priv|groups)|nltest|net1?\\\\s+(user|group|localgroup).*/domain|dsquery|klist|sharphound)")\n| table _time host parent proc cmd',
    }
    base_spl = spl_templates.get(rule_name, f'index=main rule_name="{rule_name}"')
    exclusions = tuning.get("exclusions") or []
    if exclusions:
        parts = [base_spl, '`comment("HITL-approved exclusions")`']
        for ex in exclusions:
            clauses = [f'{k}!="*{str(v)}*"' for k, v in ex.items() if v]
            if clauses:
                parts.append("| search " + " OR ".join(clauses))
        return "\n".join(parts)
    return base_spl


def _render_rule_sigma(rule_name: str, description: str, meta: dict[str, str], tuning: dict[str, Any]) -> str:
    rid = meta["rule_id"]
    level = meta["severity"].lower()
    if rule_name == EMAIL_RULE:
        req = tuning.get("required_any") or []
        lines = [
            f"title: {rule_name}",
            f"id: {rid}",
            "status: test",
            f"description: {description}",
            f"author: {meta['author']}",
            "logsource:",
            "    category: email",
            "detection:",
            "    selection_inbound:",
            "        direction:",
            "            - inbound",
            "            - external",
            "    filter_common_tld:",
            "        sender|endswith:",
            "            - '.com'",
            "            - '.net'",
            "            - '.org'",
            "            - '.edu'",
            "            - '.gov'",
            "            - '.io'",
            "            - '.co'",
        ]
        if req:
            lines.append("    selection_tuned_signals:  # HITL-approved tuning")
            if "has_link" in req:
                lines.append("        - has_link: true")
            if "has_attachment" in req:
                lines.append("        - has_attachment: true")
            if "spf_dmarc_fail" in req:
                lines.extend([
                    "        - auth_result|contains:",
                    "            - 'spf=fail'",
                    "            - 'spf=softfail'",
                    "            - 'dmarc=fail'",
                ])
            lines.append("    condition: selection_inbound and not filter_common_tld and selection_tuned_signals")
        else:
            lines.append("    condition: selection_inbound and not filter_common_tld")
        lines.extend([
            "falsepositives:",
            "    - Marketing newsletters or bulk spam from niche TLDs",
            f"level: {level}",
            "tags:",
            "    - attack.initial_access",
            "    - attack.t1566",
        ])
        return "\n".join(lines)

    if rule_name == PROCESS_RULE:
        exclusions = tuning.get("exclusions") or []
        lines = [
            f"title: {rule_name}",
            f"id: {rid}",
            "status: test",
            f"description: {description}",
            f"author: {meta['author']}",
            "logsource:",
            "    category: process_creation",
            "    product: windows",
            "detection:",
            "    selection_office_shell:",
            "        ParentImage|endswith:",
            "            - '\\\\winword.exe'",
            "            - '\\\\excel.exe'",
            "            - '\\\\outlook.exe'",
            "        Image|endswith:",
            "            - '\\\\powershell.exe'",
            "            - '\\\\cmd.exe'",
            "    selection_script_shell:",
            "        ParentImage|endswith:",
            "            - '\\\\wscript.exe'",
            "            - '\\\\cscript.exe'",
            "        Image|endswith: '\\\\powershell.exe'",
            "    selection_psh_rundll:",
            "        ParentImage|endswith: '\\\\powershell.exe'",
            "        Image|endswith: '\\\\rundll32.exe'",
            "    selection_svchost:",
            "        Image|endswith: '\\\\svchost.exe'",
            "    filter_services:",
            "        ParentImage|endswith: '\\\\services.exe'",
        ]
        cond = "(selection_office_shell or selection_script_shell or selection_psh_rundll or (selection_svchost and not filter_services))"
        if exclusions:
            filter_names = []
            for idx, ex in enumerate(exclusions, start=1):
                fname = f"filter_tuned_{idx}"
                filter_names.append(fname)
                p = str(ex.get("process_name", "")).lower()
                c = str(ex.get("command_line_contains", ""))
                lines.extend([
                    f"    {fname}:  # HITL-approved exclusion",
                    f"        Image|endswith: '\\\\{p}'",
                    f"        CommandLine|contains: '{c}'",
                ])
            cond += " and not (" + " or ".join(filter_names) + ")"
        lines.extend([
            f"    condition: {cond}",
            "falsepositives:",
            "    - Legitimate administrative scripts or Office add-ins",
            f"level: {level}",
            "tags:",
            "    - attack.execution",
            "    - attack.t1059",
            "    - attack.defense_evasion",
            "    - attack.t1055",
        ])
        return "\n".join(lines)

    lines = [
        f"title: {rule_name}",
        f"id: {rid}",
        "status: test",
        f"description: {description}",
        f"author: {meta['author']}",
        f"level: {level}",
        "logsource:",
        "    product: windows",
        f"    category: {meta.get('datasource', 'sysmon')}",
        "tags:",
        f"    - attack.{meta.get('mitre_tactic', 'execution').lower().replace(' ', '_')}",
    ]
    exclusions = tuning.get("exclusions") or []
    if exclusions:
        lines.append("# HITL-approved exclusions:")
        for idx, ex in enumerate(exclusions, start=1):
            lines.append(f"#   filter_tuned_{idx}: {json.dumps(ex)}")
    return "\n".join(lines)


RULE_AUDIT_ACTIONS = (
    "rule_tuned",
    "rule_tuning_unsupported",
    "rule_tuning_rejected",
    "rule_toggled",
    "rule_tuning_reset",
)


def _is_tuning_active(tuning: dict[str, Any]) -> bool:
    return bool(tuning.get("required_any") or tuning.get("exclusions"))


def _rule_rows(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = connection.execute("SELECT * FROM rules ORDER BY rule_name").fetchall()
    audit_rows = connection.execute(
        """SELECT target, actor, timestamp, details_json
           FROM audit_log WHERE action='rule_tuned' ORDER BY id DESC LIMIT 200"""
    ).fetchall()
    latest_tuned: dict[str, dict[str, Any]] = {}
    for a in audit_rows:
        target = a["target"]
        if target not in latest_tuned:
            try:
                det = json.loads(a["details_json"])
            except json.JSONDecodeError:
                det = {}
            latest_tuned[target] = {
                "actor": a["actor"],
                "timestamp": a["timestamp"],
                "case_id": det.get("case_id", ""),
            }
    result: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        tuning = json.loads(row["tuning_json"])
        is_tuned = _is_tuning_active(tuning)
        meta = latest_tuned.get(row["rule_name"], {}) if is_tuned else {}
        rmeta = RULE_METADATA.get(
            row["rule_name"],
            {
                "rule_id": f"SOC-RULE-{idx:03d}",
                "severity": "MEDIUM",
                "datasource": "generic",
                "mitre_tactic": "Detection",
                "mitre_technique": "Custom",
                "author": "SOC BootCamp",
            },
        )
        result.append(
            {
                "rule_id": rmeta["rule_id"],
                "name": row["rule_name"],
                "description": row["description"],
                "severity": rmeta["severity"],
                "datasource": rmeta["datasource"],
                "mitre_tactic": rmeta["mitre_tactic"],
                "mitre_technique": rmeta["mitre_technique"],
                "author": rmeta["author"],
                "enabled": bool(row["enabled"]),
                "tuning": tuning,
                "is_tuned": is_tuned,
                "proposed_condition": row["proposed_condition"],
                "updated_at": row["updated_at"],
                "last_tuned_by": meta.get("actor", ""),
                "last_case_id": meta.get("case_id", ""),
                "last_tuned_at": meta.get("timestamp", ""),
                "spl": _render_rule_spl(row["rule_name"], tuning),
                "sigma_yaml": _render_rule_sigma(row["rule_name"], row["description"], rmeta, tuning),
            }
        )
    return result


@app.on_event("startup")
async def startup() -> None:
    global _FORWARD_TASK
    init_db()
    if _auto_forward_enabled():
        _FORWARD_TASK = asyncio.create_task(_auto_forward_loop())


@app.on_event("shutdown")
async def shutdown() -> None:
    global _FORWARD_TASK, _FORWARD_WAKE_EVENT
    if _FORWARD_TASK is not None:
        _FORWARD_TASK.cancel()
        try:
            await _FORWARD_TASK
        except asyncio.CancelledError:
            pass
        _FORWARD_TASK = None
    _FORWARD_WAKE_EVENT = None


@app.get("/health")
def health():
    with _db() as connection:
        count = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {
        "status": "ok",
        "service": "splunk-light",
        "events": count,
        "hec_token_configured": bool(os.getenv("SPLUNK_HEC_TOKEN")),
        "auto_forward_alerts": _auto_forward_enabled(),
    }


@app.get("/", response_class=HTMLResponse)
def browser_console():
    return r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#121212"><title>Splunk-Light | Search &amp; Detection Rules</title><style>
:root{color-scheme:dark;--bg:#121212;--rail:#0a0a0a;--surface:#1b1b1b;--surface-2:#222;--soft:#161616;--line:#2c2c2c;--line-2:#3d3d3d;--text:#efefef;--muted:#969696;--faint:#6e6e6e;--red:#d71920;--cyan:#5c9ce6;--blue:#2c6de6;--green:#22c55e;--amber:#f59e0b;--radius:3px}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:96px}body{margin:0;min-width:320px;background:var(--bg);color:var(--text);font:13px/1.45 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding-left:48px}button,input,select{font:inherit;color:inherit}a{color:#5c9ce6;text-decoration:none}a:hover{text-decoration:underline}
.rail{position:fixed;left:0;top:0;bottom:0;width:48px;background:var(--rail);border-right:1px solid var(--line);display:flex;flex-direction:column;align-items:center;z-index:20}.rail-logo{width:48px;height:48px;display:grid;place-items:center;border-bottom:1px solid var(--line);cursor:pointer}.brand-mark{width:22px;height:22px;border-radius:50%;background:var(--red);display:grid;place-items:center;position:relative}.brand-mark::after{content:"";width:10px;height:10px;border:2px solid #fff;border-left-color:transparent;border-bottom-color:transparent;border-radius:50%;transform:rotate(45deg)}
.rail-btn{width:48px;height:42px;display:grid;place-items:center;background:transparent;border:0;border-left:2px solid transparent;color:var(--muted);cursor:pointer;padding:0}.rail-btn:hover{background:#1a1a1a;color:var(--text)}.rail-btn.active{color:var(--text);background:#242424;border-left-color:var(--red)}.rail-btn svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.topbar{height:48px;position:sticky;top:0;z-index:15;display:flex;align-items:center;justify-content:space-between;gap:14px;padding:0 18px;border-bottom:1px solid var(--line);background:var(--surface)}.brand{display:flex;align-items:center;gap:10px}.brand-title{font-weight:500;font-size:16px}.brand-sub{color:var(--muted);font-size:13px;padding-left:10px;border-left:1px solid var(--line-2)}.top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.tabbar{height:40px;position:sticky;top:48px;z-index:12;background:var(--surface);border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 18px;gap:12px}.tabs{display:flex;gap:4px;height:100%}.tab-btn{height:100%;background:transparent;border:0;border-bottom:2px solid transparent;color:var(--muted);padding:0 14px;font-size:13px;font-weight:500;cursor:pointer;display:inline-flex;align-items:center;gap:7px}.tab-btn:hover{color:var(--text)}.tab-btn.active{color:var(--text);border-bottom-color:var(--red)}
.pill-ct{font-size:10.5px;font-weight:600;padding:1px 6px;border-radius:999px;background:#2a2a2a;color:var(--text-2)}.pill-ct.amber{background:#3a2b0d;color:#fcd34d;border:1px solid #634915}.pill-ct.blue{background:#162844;color:#93c5fd;border:1px solid #284c82}.pill-ct.zero{display:none}
.state{display:inline-flex;align-items:center;gap:6px;padding:3px 8px;border:1px solid var(--line-2);border-radius:var(--radius);background:#161616;color:var(--muted);font-size:11px;font-weight:500}.dot{width:7px;height:7px;border-radius:50%;background:var(--faint)}.state.ok{border-color:#265436;color:#86efac}.state.ok .dot{background:var(--green)}.state.error{border-color:#5c2326;color:#fca5a5}.state.error .dot{background:var(--red)}
main{width:100%;max-width:1600px;margin:0 auto;padding:16px 20px 40px}.hidden{display:none!important}
.button,button.ctrl-btn{height:30px;padding:0 12px;border:1px solid var(--line-2);border-radius:var(--radius);background:#1f1f1f;color:var(--text);font-size:12px;font-weight:500;cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap}.button-primary{border-color:var(--blue);background:var(--blue);color:#fff}.button:hover:not(:disabled),button.ctrl-btn:hover:not(:disabled){background:#2c2c2c}.button-primary:hover:not(:disabled){background:#3b7cf0}button:disabled{opacity:.5;cursor:wait}.btn-sm{height:26px;padding:0 9px;font-size:11px}.btn-danger{border-color:#632428;color:#fca5a5}.btn-danger:hover:not(:disabled){background:#331618}
.overview{display:flex;gap:24px;flex-wrap:wrap;padding-bottom:14px;margin-bottom:14px;border-bottom:1px solid var(--line)}.metric{display:flex;align-items:baseline;gap:8px}.metric-label{color:var(--muted);font-size:12px}.metric-value{font-size:18px;font-weight:600;font-variant-numeric:tabular-nums}.metric.open .metric-value{color:var(--amber)}.metric.enabled .metric-value{color:var(--green)}.metric.event .metric-value{color:#5c9ce6}
.panel{margin-bottom:14px;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface);overflow:hidden}.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 16px;border-bottom:1px solid var(--line);background:#171717;flex-wrap:wrap}.panel-head h2{margin:0;font-size:13.5px;font-weight:600}.panel-head p{margin:2px 0 0;color:var(--muted);font-size:11.5px}.panel-body{padding:14px 16px}
.token-input,.filter-control{min-width:0;height:30px;padding:0 9px;border:1px solid var(--line-2);border-radius:var(--radius);background:var(--soft);color:var(--text);font-size:12px;outline:none}.token-input:focus,.filter-control:focus{border-color:#5c9ce6}.token-input{width:175px;height:28px;font-size:11px}.filter-form{display:grid;grid-template-columns:repeat(5,minmax(100px,1fr)) auto;gap:8px;align-items:end}.filter-form label{display:block;color:var(--muted);font-size:11px}.filter-control{display:block;width:100%;margin-top:4px}.hint{margin-top:7px;color:var(--faint);font-size:11px}.feedback{min-height:16px;color:var(--muted);font-size:11.5px}.feedback.error{color:#fca5a5}.feedback.success{color:#86efac}
.hist-wrap{padding:10px 16px 4px;border-bottom:1px solid var(--line);background:#141414}.hist-wrap svg{width:100%;height:96px;display:block}
.table-wrap{overflow:auto}.data-table{width:100%;border-collapse:collapse;white-space:nowrap}.data-table th{padding:9px 14px;border-bottom:1px solid var(--line);background:#161616;color:var(--muted);font-size:11.5px;font-weight:500;text-align:left}.data-table td{padding:10px 14px;border-bottom:1px solid #242424;color:#d0d0d0;font-size:12.5px;vertical-align:top}.data-table tbody tr:hover{background:#262626}.data-table tbody tr:last-child td{border-bottom:0}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}.host{color:var(--text);font-weight:500}
.tag{display:inline-block;padding:2px 7px;border:1px solid var(--line-2);border-radius:2px;color:var(--muted);font-size:10.5px;font-weight:600;white-space:nowrap}.tag.open{border-color:#5c4616;background:#2e240e;color:#fcd34d}.tag.closed,.tag.enabled{border-color:#245436;background:#132b1c;color:#86efac}.tag.tuned{border-color:#284c82;background:#15253d;color:#93c5fd}.tag.disabled{background:#261618;border-color:#5c2326;color:#fca5a5}
.event-details{min-width:240px;max-width:520px;white-space:normal}.event-details summary{color:#5c9ce6;cursor:pointer}.event-details pre,.rule-tuning{max-height:240px;overflow:auto;margin:6px 0 0;padding:10px;border:1px solid var(--line);border-radius:var(--radius);background:#0e0e0e;color:#d0d0d0;font:11px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.rule-list{display:flex;flex-direction:column;gap:12px;padding:14px}.rule-card{padding:15px 16px;border:1px solid var(--line);border-left:3px solid var(--line-2);border-radius:var(--radius);background:var(--soft)}.rule-card.is-tuned{border-left-color:var(--blue)}.rule-card.is-disabled{opacity:.65}
.rule-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.rule-title-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.rule-title-row h3{margin:0;font-size:14px;font-weight:600}.rule-actions{display:flex;gap:6px;align-items:center}
.rule-meta{display:flex;gap:18px;flex-wrap:wrap;margin:8px 0 10px;color:var(--muted);font-size:11.5px}.logic-box{background:#121212;border:1px solid var(--line);border-radius:var(--radius);padding:10px 12px;margin-top:8px}.logic-row{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap;margin:4px 0;font-size:12px}.logic-lbl{color:var(--faint);font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;min-width:110px}
.chip{display:inline-block;padding:2px 8px;border:1px solid #284c82;background:#15253d;color:#bfdbfe;border-radius:2px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;margin:1px 4px 1px 0}.chip.excl{border-color:#5c4616;background:#2a200d;color:#fde68a}
.sev{display:inline-block;padding:2px 7px;border-radius:2px;font-size:10px;font-weight:700;letter-spacing:.03em}.sev.HIGH{background:#331618;color:#ff8a8a;border:1px solid #632428}.sev.MEDIUM{background:#2e240e;color:#fcd34d;border:1px solid #5c4616}.sev.LOW{background:#132b1c;color:#86efac;border:1px solid #245436}
.syntax-wrap{margin-top:10px;border:1px solid var(--line);border-radius:var(--radius);background:#0e0e0e;overflow:hidden}.syntax-bar{display:flex;align-items:center;justify-content:space-between;background:#161616;border-bottom:1px solid var(--line);padding:0 10px;height:32px}.syntax-tabs{display:flex;gap:2px;height:100%}.syntax-tab{height:100%;background:transparent;border:0;border-bottom:2px solid transparent;color:var(--muted);padding:0 10px;font-size:11.5px;cursor:pointer}.syntax-tab:hover{color:var(--text)}.syntax-tab.active{color:var(--text);border-bottom-color:var(--red)}.syntax-code{margin:0;padding:12px 14px;font:11.5px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#d8e1ec;white-space:pre-wrap;word-break:break-word;max-height:340px;overflow:auto}
.empty{padding:28px!important;color:var(--muted)!important;text-align:center}.footer{margin-top:24px;padding-top:12px;border-top:1px solid var(--line);color:var(--faint);font-size:11px}.wrap-cell{white-space:normal;max-width:360px;word-break:break-word}
.m-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:14px}.m-card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:13px 15px}.m-lbl{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.05em}.m-val{font-size:22px;font-weight:600;margin-top:4px;font-variant-numeric:tabular-nums}.m-sub{color:var(--faint);font-size:11px;margin-top:3px}.m-val.green{color:var(--green)}.m-val.amber{color:var(--amber)}.m-val.blue{color:#5c9ce6}.m-val.red{color:#ff8a8a}
.bar-track{width:100%;height:14px;background:#141414;border:1px solid var(--line);border-radius:2px;display:flex;overflow:hidden}.bar-seg{height:100%;transition:width .25s}.bar-tp{background:#d71920}.bar-fp{background:#22c55e}.bar-open{background:#f59e0b}.bar-legend{display:flex;gap:16px;flex-wrap:wrap;margin-top:8px;font-size:11.5px;color:var(--muted)}.bar-legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:middle}
.mini-bar{display:inline-flex;align-items:center;gap:6px;min-width:105px}.mini-track{flex:1;height:6px;background:#262626;border-radius:1px;overflow:hidden}.mini-fill{height:100%;background:#2c6de6}.mini-fill.fp{background:#22c55e}.m-two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}@media(max-width:960px){.m-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.m-two{grid-template-columns:1fr}}
@media(max-width:1000px){.filter-form{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:620px){body{padding-left:0}.rail{display:none}.filter-form{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style></head><body>
<aside class="rail" aria-label="Splunk-Light navigation">
  <div class="rail-logo" onclick="switchTab('search')" title="Splunk-Light"><div class="brand-mark"></div></div>
  <button class="rail-btn active" data-rail="search" title="Search &amp; Upload" onclick="switchTab('search')"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></button>
  <button class="rail-btn" data-rail="alerts" title="Detection Alerts" onclick="switchTab('alerts')"><svg viewBox="0 0 24 24"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg></button>
  <button class="rail-btn" data-rail="rules" title="Detection Rules" onclick="switchTab('rules')"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></button>
  <button class="rail-btn" data-rail="metrics" title="SOC Metrics" onclick="switchTab('metrics')"><svg viewBox="0 0 24 24"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg></button>
</aside>

<header class="topbar">
  <div class="brand"><span class="brand-title">Splunk-Light</span><span class="brand-sub" id="breadcrumb">Search &amp; Upload</span></div>
  <div class="top-actions">
    <span id="autoForwardState" class="state"><i class="dot"></i><span>Auto-forward…</span></span>
    <span id="connectionState" class="state"><i class="dot"></i><span>Connecting</span></span>
    <input class="token-input" id="token" type="password" autocomplete="off" placeholder="HEC/API token" aria-label="Splunk HEC API token">
    <a class="button btn-sm" href="/docs">API docs</a>
  </div>
</header>

<div class="tabbar">
  <div class="tabs">
    <button class="tab-btn active" data-tab="search" onclick="switchTab('search')">Search &amp; Upload</button>
    <button class="tab-btn" data-tab="alerts" onclick="switchTab('alerts')">Alerts <span id="openAlertBadge" class="pill-ct amber zero">0</span></button>
    <button class="tab-btn" data-tab="rules" onclick="switchTab('rules')">Detection Rules <span id="tunedRuleBadge" class="pill-ct blue zero">0 tuned</span></button>
    <button class="tab-btn" data-tab="metrics" onclick="switchTab('metrics')">Metrics</button>
  </div>
  <div style="display:flex;align-items:center;gap:10px;">
    <span id="updated" class="feedback" role="status" aria-live="polite">Loading…</span>
    <button class="button btn-sm" id="refresh" type="button">Refresh</button>
  </div>
</div>

<main>
  <section class="overview" aria-label="SIEM overview">
    <article class="metric event"><div class="metric-label">Events matching query</div><strong class="metric-value" id="eventCount">—</strong></article>
    <article class="metric open"><div class="metric-label">Open alerts</div><strong class="metric-value" id="openAlertCount">—</strong></article>
    <article class="metric"><div class="metric-label">Total alerts</div><strong class="metric-value" id="alertCount">—</strong></article>
    <article class="metric enabled"><div class="metric-label">Enabled rules</div><strong class="metric-value" id="ruleCount">—</strong></article>
    <article class="metric event"><div class="metric-label">Tuned rules</div><strong class="metric-value" id="tunedRuleCount">—</strong></article>
  </section>
  <div id="feedback" class="feedback" role="status" aria-live="polite" style="margin-bottom:8px;"></div>

  <!-- TAB 1: SEARCH & UPLOAD -->
  <div id="tab-search">
    <section class="panel">
      <div class="panel-head"><div><h2>Upload sample dataset</h2><p>Ingest JSON, JSON arrays, or NDJSON logs (HEC, OTRF/Mordor, or plain objects). Matching alerts auto-forward to Triage Console.</p></div></div>
      <div class="panel-body">
        <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
          <input class="filter-control" id="datasetFile" type="file" accept=".json,.ndjson,.jsonl,.log,.txt" style="max-width:380px;margin:0;padding-top:4px;">
          <button class="button button-primary" id="uploadBtn" type="button">Upload &amp; ingest</button>
        </div>
        <div class="hint">Supports single JSON object, <code>[...]</code> array, <code>{"events":[...]}</code>, or NDJSON (up to 500 events / 5 MiB).</div>
        <div id="uploadFeedback" class="feedback" role="status" aria-live="polite" style="margin-top:6px;"></div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><div><h2>Event search</h2><p id="eventWindow">Filter historical telemetry by host, sender, or process context.</p></div></div>
      <div class="panel-body">
        <form id="filters" class="filter-form">
          <label>Host<input class="filter-control" name="host" placeholder="e.g. win-3459"></label>
          <label>Sender<input class="filter-control" name="sender" placeholder="email address"></label>
          <label>Process<input class="filter-control" name="process_name" placeholder="svchost.exe"></label>
          <label>Parent process<input class="filter-control" name="parent_process" placeholder="services.exe"></label>
          <label>Time window<select class="filter-control" name="since_hours"><option value="24">24 hours</option><option value="168" selected>7 days</option><option value="720">30 days</option></select></label>
          <button class="button button-primary" type="submit">Search</button>
        </form>
      </div>
      <div class="hist-wrap" aria-label="Event timeline"><svg id="eventHist" viewBox="0 0 800 96" preserveAspectRatio="none"></svg></div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Host</th><th>Source / type</th><th>Sender / process</th><th>Event evidence</th></tr></thead><tbody id="events"><tr><td class="empty" colspan="5">Loading telemetry…</td></tr></tbody></table></div>
    </section>
  </div>

  <!-- TAB 2: ALERTS -->
  <div id="tab-alerts" class="hidden">
    <section class="panel">
      <div class="panel-head">
        <div><h2>Detection alerts</h2><p>Alerts generated by deterministic rules at ingest time and forwarded into the triage queue.</p></div>
        <select id="alertStatusFilter" class="filter-control" style="width:180px;margin:0;" onchange="renderAlerts(alertsCache)">
          <option value="all">Status: All</option>
          <option value="OPEN">Status: OPEN</option>
          <option value="ESCALATED">Status: ESCALATED</option>
          <option value="CLOSED_BENIGN_FP">Status: CLOSED_BENIGN_FP</option>
        </select>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Status</th><th>Forwarding / Case</th><th>Rule</th><th>Host</th><th>Created</th><th>Alert ID</th></tr></thead><tbody id="alerts"><tr><td class="empty" colspan="6">Loading alerts…</td></tr></tbody></table></div>
    </section>
  </div>

  <!-- TAB 3: DETECTION RULES -->
  <div id="tab-rules" class="hidden">
    <section class="panel">
      <div class="panel-head">
        <div><h2>Detection rules inventory</h2><p>All rules currently loaded in Splunk-Light. Click any row to jump to its full description, SPL, and Sigma YAML syntax.</p></div>
        <div style="display:flex;align-items:center;gap:8px;"><span id="totalRulesBadge" class="tag">0 total</span><a class="button btn-sm" href="/api/rules">JSON API</a></div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Rule ID</th><th>Rule Name</th><th>Severity</th><th>MITRE ATT&amp;CK</th><th>Source</th><th>Status</th><th>Tuning</th><th>Updated</th></tr></thead>
          <tbody id="rulesTableBody"><tr><td class="empty" colspan="8">Loading rules…</td></tr></tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div><h2>Rule definitions &amp; syntax (Splunk SPL / Sigma YAML)</h2><p>Syntax updates dynamically when HITL tuning is approved (<code>approved_all</code>) in the Triage Console.</p></div>
      </div>
      <div id="rules" class="rule-list"><div class="empty">Loading rules…</div></div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div><h2>Rule tuning &amp; approval history</h2><p>Audit trail of every rule change, HITL approval/rejection, toggle, and reset.</p></div>
        <select id="auditFilter" class="filter-control" style="width:190px;margin:0;" onchange="loadAudit()">
          <option value="rules" selected>Rule tuning events</option>
          <option value="all">All audit events</option>
        </select>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Time</th><th>Action</th><th>Rule / Target</th><th>Reviewer</th><th>Case ID</th><th>Condition / Notes</th><th>Diff</th></tr></thead>
          <tbody id="auditBody"><tr><td class="empty" colspan="7">Loading audit history…</td></tr></tbody>
        </table>
      </div>
    </section>
  </div>

  <!-- TAB 4: SOC METRICS -->
  <div id="tab-metrics" class="hidden">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;gap:10px;flex-wrap:wrap;">
      <div><strong style="font-size:14px;">SOC Performance &amp; Detection Accuracy</strong> <span class="muted" style="font-size:12px;margin-left:6px;">Calculated from ingested events, alert lifecycle timestamps, and HITL dispositions.</span></div>
      <select id="metricsWindow" class="filter-control" style="width:160px;margin:0;" onchange="loadMetrics()">
        <option value="24">Last 24 hours</option>
        <option value="168" selected>Last 7 days</option>
        <option value="720">Last 30 days</option>
        <option value="0">All time</option>
      </select>
    </div>

    <div class="m-grid" id="metricsKpis">
      <div class="m-card"><div class="m-lbl">MTTD (Mean Time to Detect)</div><div class="m-val blue" id="mMttd">—</div><div class="m-sub" id="mMttdMed">Median: —</div></div>
      <div class="m-card"><div class="m-lbl">MTTF (Alert → Triage Queue)</div><div class="m-val blue" id="mMttf">—</div><div class="m-sub" id="mFwdRate">Auto-forward: —</div></div>
      <div class="m-card"><div class="m-lbl">MTTR (Mean Time to Resolve)</div><div class="m-val green" id="mMttr">—</div><div class="m-sub" id="mMttrMed">Median: —</div></div>
      <div class="m-card"><div class="m-lbl">Precision (TP Rate)</div><div class="m-val green" id="mPrec">—</div><div class="m-sub">Escalated / (Escalated + FP)</div></div>
      <div class="m-card"><div class="m-lbl">False Positive Rate</div><div class="m-val amber" id="mFpr">—</div><div class="m-sub">Benign FP / (Escalated + FP)</div></div>
      <div class="m-card"><div class="m-lbl">Alert / Event Ratio</div><div class="m-val" id="mRatio">—</div><div class="m-sub" id="mRatioSub">Noise volume indicator</div></div>
      <div class="m-card"><div class="m-lbl">Escalated (TP) / Benign (FP)</div><div class="m-val" id="mDisp">—</div><div class="m-sub" id="mOpenSub">Open: —</div></div>
      <div class="m-card"><div class="m-lbl">Rule Tuning Changes</div><div class="m-val blue" id="mTunings">—</div><div class="m-sub" id="mTunedSub">Tuned rules: —</div></div>
    </div>

    <section class="panel">
      <div class="panel-head"><div><h2>Alert disposition breakdown</h2><p>Distribution of escalated true positives, closed benign false positives, and still-open alerts.</p></div><a class="button btn-sm" href="/api/metrics">JSON API</a></div>
      <div class="panel-body">
        <div class="bar-track" id="outcomeBar"><div class="bar-seg bar-tp" style="width:0%"></div><div class="bar-seg bar-fp" style="width:0%"></div><div class="bar-seg bar-open" style="width:0%"></div></div>
        <div class="bar-legend" id="outcomeLegend">
          <span><i style="background:#d71920"></i>Escalated (TP): <strong id="legTp">0</strong></span>
          <span><i style="background:#22c55e"></i>Benign (FP): <strong id="legFp">0</strong></span>
          <span><i style="background:#f59e0b"></i>Open: <strong id="legOpen">0</strong></span>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><div><h2>Per-rule detection accuracy &amp; SLA</h2><p>Track precision, false positive rate, MTTD, MTTR, and tuning iterations for every rule.</p></div></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Rule ID</th><th>Rule Name</th><th>State</th><th>Total</th><th>Open</th><th>Escalated (TP)</th><th>Benign (FP)</th><th>Precision</th><th>FP Rate</th><th>Avg MTTD</th><th>Avg MTTR</th><th>Tunings</th></tr></thead>
          <tbody id="metricsRuleBody"><tr><td class="empty" colspan="12">Loading metrics…</td></tr></tbody>
        </table>
      </div>
    </section>

    <div class="m-two">
      <section class="panel">
        <div class="panel-head"><div><h2>Top alerting hosts</h2><p>Hosts generating the most alerts in this window.</p></div></div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Host</th><th>Alerts</th></tr></thead><tbody id="topHostsBody"><tr><td class="empty" colspan="2">—</td></tr></tbody></table></div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Top alerting senders</h2><p>Email senders generating the most alerts in this window.</p></div></div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Sender</th><th>Alerts</th></tr></thead><tbody id="topSendersBody"><tr><td class="empty" colspan="2">—</td></tr></tbody></table></div>
      </section>
    </div>
  </div>

  <footer class="footer">Splunk-Light · Lightweight HEC/Search SIEM compatibility service · <a href="/docs">OpenAPI docs</a> · Auto-refreshes every 10 seconds.</footer>
</main>

<script>
const token=document.getElementById('token'),feedback=document.getElementById('feedback');
let loading=false,currentTab='search',alertsCache=[];
const BASE_LOGIC={
  'External Sender + Unusual TLD':'Inbound external sender whose domain uses an uncommon TLD (e.g. .xyz, .top, .online, .invalid).',
  'Uncommon Parent-Child Process Relationship':'Sysmon/process creation matching suspicious parent-child pairs (e.g. winword→powershell, wscript→powershell) or svchost.exe not spawned by services.exe.'
};

function headers(){return token.value.trim()?{Authorization:'Splunk '+token.value.trim()}:{};}
async function apiJson(url,opts={}){
  const res=await fetch(url,{...opts,headers:{...headers(),...(opts.headers||{})}});
  let data={};try{data=await res.json();}catch(_){}
  if(!res.ok)throw new Error(data.detail||`HTTP ${res.status}`);
  return data;
}
function text(parent,tag,className,value){const n=document.createElement(tag);if(className)n.className=className;n.textContent=value??'—';parent.append(n);return n;}
function formatTime(v){if(!v)return'—';const d=new Date(v);return Number.isNaN(d.getTime())?v:d.toLocaleString();}
function emptyRow(body,msg,cols){body.replaceChildren();const r=document.createElement('tr');const c=text(r,'td','empty',msg);c.colSpan=cols;body.append(r);}

function switchTab(tab){
  if(!['search','alerts','rules','metrics'].includes(tab))tab='search';
  currentTab=tab;
  for(const name of ['search','alerts','rules','metrics']){
    document.getElementById('tab-'+name).classList.toggle('hidden',name!==tab);
  }
  document.querySelectorAll('.tab-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));
  document.querySelectorAll('.rail-btn').forEach(b=>b.classList.toggle('active',b.dataset.rail===tab));
  const titles={search:'Search & Upload',alerts:'Detection Alerts',rules:'Detection Rules',metrics:'SOC Metrics'};
  document.getElementById('breadcrumb').textContent=titles[tab];
  if(location.hash!=='#'+tab)history.replaceState(null,'','#'+tab);
  if(tab==='rules')loadAudit();
  if(tab==='metrics')loadMetrics();
}

function renderHistogram(events){
  const svg=document.getElementById('eventHist');if(!svg)return;
  const buckets=20,counts=new Array(buckets).fill(0);
  const times=(events||[]).map(e=>new Date(e.time).getTime()).filter(t=>!Number.isNaN(t));
  if(times.length){
    const min=Math.min(...times),max=Math.max(...times),span=Math.max(1000,max-min);
    for(const t of times){const idx=Math.min(buckets-1,Math.floor(((t-min)/span)*buckets));counts[idx]++;}
  }
  const peak=Math.max(1,...counts),w=800/buckets;
  let g='<line x1="0" y1="78" x2="800" y2="78" stroke="#2c2c2c" stroke-width="1"/><line x1="0" y1="42" x2="800" y2="42" stroke="#222" stroke-width="1"/>';
  for(let i=0;i<buckets;i++){
    const h=counts[i]?Math.max(4,(counts[i]/peak)*68):0;
    g+=`<rect x="${(i*w+w*0.2).toFixed(1)}" y="${(78-h).toFixed(1)}" width="${(w*0.6).toFixed(1)}" height="${h.toFixed(1)}" fill="#4b82e5"/>`;
  }
  svg.innerHTML=g;
}

function renderEvents(data){
  renderHistogram(data.events||[]);
  const body=document.getElementById('events');body.replaceChildren();
  if(!data.events?.length){emptyRow(body,'No events match these filters. Try broadening the time window or uploading a dataset above.',5);return;}
  for(const ev of data.events){
    const row=document.createElement('tr');
    text(row,'td','',formatTime(ev.time));
    text(row,'td','host',ev.host||'—');
    text(row,'td','',`${ev.source||'—'} · ${ev.sourcetype||'—'}`);
    text(row,'td','',ev.sender||[ev.process_name,ev.parent_process?`parent: ${ev.parent_process}`:null].filter(Boolean).join(' · ')||'—');
    const cell=document.createElement('td'),det=document.createElement('details');det.className='event-details';
    text(det,'summary','',`Inspect event #${ev.event_id}`);
    text(det,'pre','',JSON.stringify(ev.event,null,2));
    cell.append(det);row.append(cell);body.append(row);
  }
}

function renderAlerts(items){
  alertsCache=items||[];
  const body=document.getElementById('alerts');body.replaceChildren();
  const filter=document.getElementById('alertStatusFilter')?.value||'all';
  const visible=filter==='all'?alertsCache:alertsCache.filter(a=>a.status===filter);
  if(!visible.length){emptyRow(body,'No alerts match this filter.',6);return;}
  for(const alert of visible){
    const row=document.createElement('tr'),sc=document.createElement('td');
    text(sc,'span',`tag ${alert.status==='OPEN'?'open':'closed'}`,alert.status);row.append(sc);
    const fc=document.createElement('td');
    const fs=alert.forward_status||'PENDING';
    text(fc,'span',`tag ${fs==='FORWARDED'?'enabled':(fs==='FAILED'?'disabled':'open')}`,fs);
    if(alert.triage_case_id){text(fc,'div','mono',alert.triage_case_id).style.marginTop='4px';}
    if(alert.forward_error){const e=text(fc,'div','',alert.forward_error);e.style.color='#fca5a5';e.style.fontSize='10.5px';e.style.maxWidth='220px';e.style.whiteSpace='normal';}
    if(alert.status==='OPEN'&&fs!=='FORWARDED'){
      const btn=text(fc,'button','button btn-sm','Retry');btn.style.marginLeft='6px';
      btn.addEventListener('click',()=>retryForward(alert.alert_id,btn));
    }
    row.append(fc);
    const rc=document.createElement('td');
    const rlink=text(rc,'a','',alert.rule_name);rlink.href='#rules';
    rlink.addEventListener('click',e=>{e.preventDefault();switchTab('rules');});
    row.append(rc);
    text(row,'td','host',alert.host||'—');
    text(row,'td','',formatTime(alert.created_at));
    const id=text(row,'td','mono',alert.alert_id);id.title=alert.alert_id;
    body.append(row);
  }
}

function renderRules(items){
  const tbody=document.getElementById('rulesTableBody');
  const totalBadge=document.getElementById('totalRulesBadge');
  if(totalBadge)totalBadge.textContent=`${items.length} total`;
  if(tbody){
    tbody.replaceChildren();
    if(!items.length){emptyRow(tbody,'No detection rules configured.',8);}
    for(const rule of items){
      const tuned=Boolean(rule.is_tuned||(rule.tuning?.required_any?.length)||(rule.tuning?.exclusions?.length));
      const tr=document.createElement('tr');tr.style.cursor='pointer';
      const idCell=text(tr,'td','mono',rule.rule_id||'—');idCell.style.color='#5c9ce6';
      text(tr,'td','host',rule.name);
      const sevC=document.createElement('td');text(sevC,'span',`sev ${rule.severity||'MEDIUM'}`,rule.severity||'MEDIUM');tr.append(sevC);
      text(tr,'td','',rule.mitre_technique||'—');
      text(tr,'td','mono',(rule.datasource||'—').toUpperCase());
      const stC=document.createElement('td');text(stC,'span',`tag ${rule.enabled?'enabled':'disabled'}`,rule.enabled?'ENABLED':'DISABLED');tr.append(stC);
      const tuC=document.createElement('td');text(tuC,'span',`tag ${tuned?'tuned':''}`,tuned?'TUNED':'DEFAULT');tr.append(tuC);
      text(tr,'td','',formatTime(rule.updated_at));
      tr.addEventListener('click',()=>{
        const target=document.getElementById('rule-card-'+(rule.rule_id||rule.name));
        if(target)target.scrollIntoView({behavior:'smooth',block:'start'});
      });
      tbody.append(tr);
    }
  }

  const root=document.getElementById('rules');root.replaceChildren();
  if(!items.length){text(root,'div','empty','No detection rules configured.');return;}
  for(const rule of items){
    const tuned=Boolean(rule.is_tuned||(rule.tuning?.required_any?.length)||(rule.tuning?.exclusions?.length));
    const card=document.createElement('article');
    card.id='rule-card-'+(rule.rule_id||rule.name);
    card.className=`rule-card ${tuned?'is-tuned':''} ${rule.enabled?'':'is-disabled'}`;

    const head=document.createElement('div');head.className='rule-head';
    const tr=document.createElement('div');tr.className='rule-title-row';
    const rid=text(tr,'span','tag tuned mono',rule.rule_id||'RULE');rid.style.color='#93c5fd';
    text(tr,'h3','',rule.name);
    text(tr,'span',`sev ${rule.severity||'MEDIUM'}`,rule.severity||'MEDIUM');
    text(tr,'span',`tag ${rule.enabled?'enabled':'disabled'}`,rule.enabled?'ENABLED':'DISABLED');
    text(tr,'span',`tag ${tuned?'tuned':''}`,tuned?'TUNED':'DEFAULT');
    head.append(tr);

    const acts=document.createElement('div');acts.className='rule-actions';
    const tBtn=text(acts,'button','button btn-sm',rule.enabled?'Disable':'Enable');
    tBtn.addEventListener('click',()=>toggleRule(rule.name,tBtn));
    const rBtn=text(acts,'button','button btn-sm btn-danger','Reset tuning');
    rBtn.disabled=!tuned&&!rule.proposed_condition;
    rBtn.addEventListener('click',()=>resetRuleTuning(rule.name,rBtn));
    head.append(acts);
    card.append(head);

    const desc=text(card,'p','',rule.description||'');desc.style.margin='8px 0 0';desc.style.color='var(--text)';desc.style.fontSize='12.5px';

    const meta=document.createElement('div');meta.className='rule-meta';
    text(meta,'span','',`MITRE: ${rule.mitre_technique||'—'} (${rule.mitre_tactic||'—'})`);
    text(meta,'span','',`Source: ${rule.datasource||'—'}`);
    text(meta,'span','',`Author: ${rule.author||'—'}`);
    text(meta,'span','',`Updated: ${formatTime(rule.updated_at)}`);
    if(rule.last_tuned_by)text(meta,'span','',`Last approved by: ${rule.last_tuned_by}`);
    if(rule.last_case_id){
      const cs=text(meta,'span','mono',`Case: ${rule.last_case_id}`);cs.style.color='#5c9ce6';
    }
    card.append(meta);

    const box=document.createElement('div');box.className='logic-box';
    const req=rule.tuning?.required_any||[];
    const excl=rule.tuning?.exclusions||[];
    const tuneRow=document.createElement('div');tuneRow.className='logic-row';
    text(tuneRow,'span','logic-lbl','Active tuning');
    const vals=document.createElement('div');
    if(req.length){
      text(vals,'span','','AND requires any of: ').style.color='var(--muted)';
      for(const f of req)text(vals,'span','chip',f);
    }
    if(excl.length){
      text(vals,'span','','AND NOT matching: ').style.color='var(--muted)';
      for(const ex of excl)text(vals,'span','chip excl',`${ex.process_name||'*'} contains "${ex.command_line_contains||''}"`);
    }
    if(!req.length&&!excl.length){
      const none=text(vals,'span','','None (running default detection logic).');none.style.color='var(--faint)';
    }
    tuneRow.append(vals);box.append(tuneRow);

    if(rule.proposed_condition){
      const pRow=document.createElement('div');pRow.className='logic-row';
      text(pRow,'span','logic-lbl','Approved note');
      const pc=text(pRow,'span','mono',rule.proposed_condition);pc.style.color='#d8e6f8';
      box.append(pRow);
    }
    card.append(box);

    // Syntax viewer: Splunk SPL | Sigma YAML | Raw JSON
    const sw=document.createElement('div');sw.className='syntax-wrap';
    const sb=document.createElement('div');sb.className='syntax-bar';
    const stabs=document.createElement('div');stabs.className='syntax-tabs';
    const code=document.createElement('pre');code.className='syntax-code';
    const formats={
      spl:rule.spl||'',
      sigma:rule.sigma_yaml||'',
      json:JSON.stringify({rule_id:rule.rule_id,name:rule.name,enabled:rule.enabled,severity:rule.severity,tuning:rule.tuning,proposed_condition:rule.proposed_condition,updated_at:rule.updated_at},null,2)
    };
    let activeFmt='spl';
    code.textContent=formats.spl;
    const copyBtn=text(sb,'button','button btn-sm','Copy');
    copyBtn.addEventListener('click',async()=>{
      try{await navigator.clipboard.writeText(formats[activeFmt]);copyBtn.textContent='Copied';setTimeout(()=>copyBtn.textContent='Copy',1200);}
      catch(_){copyBtn.textContent='Failed';setTimeout(()=>copyBtn.textContent='Copy',1200);}
    });
    for(const [key,label] of [['spl','Splunk SPL'],['sigma','Sigma (YAML)'],['json','Raw JSON']]){
      const b=text(stabs,'button',`syntax-tab ${key==='spl'?'active':''}`,label);
      b.addEventListener('click',()=>{
        activeFmt=key;
        code.textContent=formats[key];
        stabs.querySelectorAll('.syntax-tab').forEach(x=>x.classList.toggle('active',x===b));
      });
    }
    sb.prepend(stabs);
    sw.append(sb,code);
    card.append(sw);
    root.append(card);
  }
}

function actionTagClass(action){
  if(action==='rule_tuned')return'tuned';
  if(action==='rule_toggled'||action==='alert_status_updated')return'enabled';
  if(action==='rule_tuning_rejected'||action==='rule_tuning_unsupported'||action==='rule_tuning_reset')return'open';
  return'';
}

async function loadAudit(){
  const body=document.getElementById('auditBody');
  const cat=document.getElementById('auditFilter')?.value||'rules';
  try{
    const data=await apiJson(`/api/audit?limit=100${cat==='rules'?'&category=rules':''}`);
    const rows=data.audit||[];
    body.replaceChildren();
    if(!rows.length){emptyRow(body,'No rule tuning audit events recorded yet. Approve a draft tuning in the Triage Console to see it here.',7);return;}
    for(const a of rows){
      const d=a.details||{};
      const tr=document.createElement('tr');
      text(tr,'td','',formatTime(a.timestamp));
      const ac=document.createElement('td');text(ac,'span',`tag ${actionTagClass(a.action)}`,a.action);tr.append(ac);
      text(tr,'td','host',a.target||'—');
      text(tr,'td','',a.actor||'—');
      const cc=text(tr,'td','mono',d.case_id||'—');if(d.case_id)cc.style.color='#5c9ce6';
      const note=d.proposed_condition||d.analyst_notes||(d.enabled!==undefined?`enabled=${d.enabled}`:'—');
      text(tr,'td','wrap-cell',note);
      const dc=document.createElement('td');
      if(d.previous_tuning!==undefined||d.tuning!==undefined){
        const det=document.createElement('details');det.className='event-details';
        text(det,'summary','','Before → After');
        text(det,'pre','',JSON.stringify({before:d.previous_tuning??null,after:d.tuning??null},null,2));
        dc.append(det);
      }else{text(dc,'span','','—');}
      tr.append(dc);
      body.append(tr);
    }
  }catch(err){emptyRow(body,`Could not load audit log: ${err.message}`,7);}
}

async function toggleRule(name,btn){
  btn.disabled=true;
  try{
    await apiJson(`/api/rules/${encodeURIComponent(name)}/toggle`,{method:'POST'});
    await loadDashboard();
    await loadAudit();
  }catch(err){feedback.textContent=`Toggle failed: ${err.message}`;feedback.className='feedback error';}
  finally{btn.disabled=false;}
}

async function resetRuleTuning(name,btn){
  if(!confirm(`Reset tuning for "${name}" back to default?`))return;
  btn.disabled=true;
  try{
    await apiJson(`/api/rules/${encodeURIComponent(name)}/reset-tuning`,{method:'POST'});
    await loadDashboard();
    await loadAudit();
  }catch(err){feedback.textContent=`Reset failed: ${err.message}`;feedback.className='feedback error';btn.disabled=false;}
}

async function retryForward(alertId,btn){
  btn.disabled=true;btn.textContent='Sending…';
  try{
    await apiJson('/api/forward-alert/'+encodeURIComponent(alertId),{method:'POST'});
    await loadDashboard();
  }catch(err){feedback.textContent=`Forward failed: ${err.message}`;feedback.className='feedback error';btn.disabled=false;btn.textContent='Retry';}
}

async function uploadDataset(){
  const input=document.getElementById('datasetFile'),btn=document.getElementById('uploadBtn'),uf=document.getElementById('uploadFeedback');
  const file=input.files&&input.files[0];
  if(!file){uf.textContent='Choose a JSON or NDJSON file first.';uf.className='feedback error';return;}
  btn.disabled=true;btn.textContent='Uploading…';uf.className='feedback';uf.textContent=`Reading ${file.name}…`;
  try{
    const body=await file.text();
    const data=await apiJson('/api/events/upload',{method:'POST',headers:{'Content-Type':'application/json'},body});
    uf.className='feedback success';
    uf.textContent=`Ingested ${data.events_ingested} event(s), created ${data.alerts_created} alert(s).`+(data.alerts_created&&data.auto_forward_enabled?' Auto-forwarding to triage agent…':'');
    input.value='';
    await loadDashboard();
    if(data.alerts_created)setTimeout(loadDashboard,1500);
  }catch(err){uf.className='feedback error';uf.textContent=`Upload failed: ${err.message}`;}
  finally{btn.disabled=false;btn.textContent='Upload & ingest';}
}

function fmtDur(sec){
  if(sec==null)return'—';
  if(sec<1)return`${Math.round(sec*1000)} ms`;
  if(sec<60)return`${sec.toFixed(1)} s`;
  if(sec<3600)return`${(sec/60).toFixed(1)} m`;
  return`${(sec/3600).toFixed(2)} h`;
}
function fmtPct(v){return v==null?'—':`${v}%`;}
function makeMiniBar(pct,cls=''){
  const wrap=document.createElement('div');wrap.className='mini-bar';
  const track=document.createElement('div');track.className='mini-track';
  const fill=document.createElement('div');fill.className=`mini-fill ${cls}`;fill.style.width=`${pct??0}%`;
  track.append(fill);wrap.append(track);text(wrap,'span','mono',fmtPct(pct));
  return wrap;
}
async function loadMetrics(){
  const win=document.getElementById('metricsWindow')?.value??'168';
  try{
    const d=await apiJson(`/api/metrics?since_hours=${encodeURIComponent(win)}`);
    const s=d.summary||{};
    document.getElementById('mMttd').textContent=fmtDur(s.mttd_seconds);
    document.getElementById('mMttdMed').textContent=`Median: ${fmtDur(s.mttd_median_seconds)}`;
    document.getElementById('mMttf').textContent=fmtDur(s.mttf_seconds);
    document.getElementById('mFwdRate').textContent=`Auto-forward: ${fmtPct(s.auto_forward_rate_pct)} (${s.forwarded_alerts??0}/${s.total_alerts??0})`;
    document.getElementById('mMttr').textContent=fmtDur(s.mttr_seconds);
    document.getElementById('mMttrMed').textContent=`Median: ${fmtDur(s.mttr_median_seconds)}`;
    document.getElementById('mPrec').textContent=fmtPct(s.precision_pct);
    document.getElementById('mFpr').textContent=fmtPct(s.fp_rate_pct);
    document.getElementById('mRatio').textContent=fmtPct(s.alert_to_event_ratio_pct);
    document.getElementById('mRatioSub').textContent=`${s.total_alerts??0} alerts / ${s.total_events??0} events`;
    document.getElementById('mDisp').textContent=`${s.escalated_tp??0} / ${s.benign_fp??0}`;
    document.getElementById('mOpenSub').textContent=`Open: ${s.open_alerts??0} · Closed: ${s.closed_alerts??0}`;
    document.getElementById('mTunings').textContent=s.rule_tuning_changes??0;
    document.getElementById('mTunedSub').textContent=`Tuned rules: ${s.tuned_rules??0}/${s.total_rules??0}`;

    const tot=Math.max(1,(s.escalated_tp||0)+(s.benign_fp||0)+(s.open_alerts||0));
    const bar=document.getElementById('outcomeBar');
    bar.children[0].style.width=`${((s.escalated_tp||0)/tot)*100}%`;
    bar.children[1].style.width=`${((s.benign_fp||0)/tot)*100}%`;
    bar.children[2].style.width=`${((s.open_alerts||0)/tot)*100}%`;
    document.getElementById('legTp').textContent=s.escalated_tp??0;
    document.getElementById('legFp').textContent=s.benign_fp??0;
    document.getElementById('legOpen').textContent=s.open_alerts??0;

    const rb=document.getElementById('metricsRuleBody');rb.replaceChildren();
    for(const r of (d.by_rule||[])){
      const tr=document.createElement('tr');
      const idc=text(tr,'td','mono',r.rule_id);idc.style.color='#5c9ce6';
      text(tr,'td','host',r.rule_name);
      const stc=document.createElement('td');
      text(stc,'span',`tag ${r.is_tuned?'tuned':''}`,r.is_tuned?'TUNED':'DEFAULT');tr.append(stc);
      text(tr,'td','mono',r.total_alerts);
      text(tr,'td','mono',r.open);
      text(tr,'td','mono',r.escalated_tp);
      text(tr,'td','mono',r.benign_fp);
      const pc=document.createElement('td');pc.append(makeMiniBar(r.precision_pct));tr.append(pc);
      const fc=document.createElement('td');fc.append(makeMiniBar(r.fp_rate_pct,'fp'));tr.append(fc);
      text(tr,'td','mono',fmtDur(r.avg_mttd_s));
      text(tr,'td','mono',fmtDur(r.avg_mttr_s));
      text(tr,'td','mono',r.tuning_changes);
      rb.append(tr);
    }
    if(!(d.by_rule||[]).length)emptyRow(rb,'No rules available.',12);

    const hb=document.getElementById('topHostsBody');hb.replaceChildren();
    for(const h of (d.top_hosts||[])){const tr=document.createElement('tr');text(tr,'td','mono',h.host);text(tr,'td','mono',h.count);hb.append(tr);}
    if(!(d.top_hosts||[]).length)emptyRow(hb,'No alerting hosts in window.',2);

    const sb=document.getElementById('topSendersBody');sb.replaceChildren();
    for(const x of (d.top_senders||[])){const tr=document.createElement('tr');text(tr,'td','mono',x.sender);text(tr,'td','mono',x.count);sb.append(tr);}
    if(!(d.top_senders||[]).length)emptyRow(sb,'No alerting senders in window.',2);
  }catch(err){feedback.textContent=`Could not load metrics: ${err.message}`;feedback.className='feedback error';}
}

async function loadDashboard(){
  if(loading)return;loading=true;document.getElementById('refresh').disabled=true;
  try{
    const form=new FormData(document.getElementById('filters'));const params=new URLSearchParams();
    for(const [k,v] of form.entries())if(v)params.set(k,v);
    params.set('limit','100');
    const [health,events,rules,alerts]=await Promise.all([
      apiJson('/health'),apiJson('/api/events/search?'+params.toString()),apiJson('/api/rules'),apiJson('/api/alerts')
    ]);
    const evItems=events.events||[],rItems=rules.rules||[],aItems=alerts.alerts||[];
    const openCt=aItems.filter(a=>a.status==='OPEN').length;
    const tunedCt=rItems.filter(r=>r.is_tuned||(r.tuning?.required_any?.length)||(r.tuning?.exclusions?.length)).length;
    document.getElementById('eventCount').textContent=events.total??evItems.length;
    document.getElementById('eventWindow').textContent=`Matching records · ${form.get('since_hours')}h window`;
    document.getElementById('openAlertCount').textContent=openCt;
    document.getElementById('alertCount').textContent=aItems.length;
    document.getElementById('ruleCount').textContent=rItems.filter(r=>r.enabled).length;
    document.getElementById('tunedRuleCount').textContent=tunedCt;

    const ob=document.getElementById('openAlertBadge');ob.textContent=openCt;ob.classList.toggle('zero',openCt===0);
    const tb=document.getElementById('tunedRuleBadge');tb.textContent=`${tunedCt} tuned`;tb.classList.toggle('zero',tunedCt===0);

    renderEvents(events);renderAlerts(aItems);renderRules(rItems);
    const st=document.getElementById('connectionState');st.className='state ok';st.lastElementChild.textContent=`${health.events??0} events`;
    const af=document.getElementById('autoForwardState');af.className=`state ${health.auto_forward_alerts?'ok':''}`;af.lastElementChild.textContent=health.auto_forward_alerts?'Auto-forward ON':'Auto-forward OFF';
    document.getElementById('updated').textContent=`Updated ${new Date().toLocaleTimeString()}`;
    feedback.textContent='';
    if(currentTab==='rules')loadAudit();
    if(currentTab==='metrics')loadMetrics();
  }catch(err){
    feedback.textContent=`Could not load SIEM data: ${err.message}`;feedback.className='feedback error';
    const st=document.getElementById('connectionState');st.className='state error';st.lastElementChild.textContent='Disconnected';
  }finally{loading=false;document.getElementById('refresh').disabled=false;}
}

document.getElementById('refresh').addEventListener('click',loadDashboard);
document.getElementById('uploadBtn').addEventListener('click',uploadDataset);
document.getElementById('filters').addEventListener('submit',e=>{e.preventDefault();loadDashboard();});
token.addEventListener('change',loadDashboard);
const initialHash=(location.hash||'').replace('#','');
if(['search','alerts','rules','metrics'].includes(initialHash))switchTab(initialHash);
loadDashboard();setInterval(loadDashboard,10000);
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
    if stored["alerts"]:
        _notify_forwarder()
    return {
        "text": "Success",
        "code": 0,
        "events_ingested": 1,
        "event_id": stored["event_id"],
        "alerts": stored["alerts"],
    }


@app.post("/api/events/upload", dependencies=[Depends(require_token)])
async def upload_dataset(request: Request):
    raw = await _read_limited_body(request, max_bytes=MAX_UPLOAD_BODY_BYTES)
    payloads = _parse_upload_payload(raw)
    all_alerts: list[dict[str, Any]] = []
    event_ids: list[int] = []
    with _db() as connection:
        for payload in payloads:
            stored = _ingest(connection, payload)
            event_ids.append(stored["event_id"])
            all_alerts.extend(stored["alerts"])
        _record_audit(
            connection,
            "dataset_uploaded",
            "events",
            "splunk-ui",
            {"events_ingested": len(event_ids), "alerts_created": len(all_alerts)},
        )
    if all_alerts:
        _notify_forwarder()
    return {
        "text": "Success",
        "events_ingested": len(event_ids),
        "alerts_created": len(all_alerts),
        "alerts": all_alerts,
        "auto_forward_enabled": _auto_forward_enabled(),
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
    if stored["alerts"]:
        _notify_forwarder()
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
        rules = _rule_rows(connection)
        return {"total": len(rules), "rules": rules}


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


@app.get("/api/events/prevalence", dependencies=[Depends(require_token)])
def event_prevalence(
    process_name: str = Query(..., min_length=1, max_length=255),
    parent_process: str | None = Query(default=None, max_length=255),
    host: str | None = Query(default=None, max_length=255),
    since_hours: int = Query(default=720, ge=1, le=8760),
):
    cutoff = _iso(_utcnow() - timedelta(hours=since_hours))
    proc = _basename(process_name)
    clauses = ["event_time >= ?", "lower(process_name) = ?"]
    params: list[Any] = [cutoff, proc]
    if parent_process:
        clauses.append("lower(parent_process) = ?")
        params.append(_basename(parent_process))
    where = " AND ".join(clauses)
    with _db() as connection:
        total = connection.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
        host_rows = connection.execute(
            f"SELECT host, COUNT(*) AS cnt FROM events WHERE {where} AND host != '' GROUP BY host ORDER BY cnt DESC LIMIT 20",
            params,
        ).fetchall()
        this_host = 0
        if host:
            this_host = connection.execute(
                f"SELECT COUNT(*) FROM events WHERE {where} AND host = ?",
                [*params, host],
            ).fetchone()[0]
    distinct_hosts = len(host_rows)
    rarity = "RARE_FIRST_SEEN" if total <= 1 else ("UNCOMMON" if total <= 3 and distinct_hosts <= 2 else "COMMON")
    return {
        "process_name": proc,
        "parent_process": _basename(parent_process) if parent_process else "",
        "since_hours": since_hours,
        "total_matches": total,
        "distinct_hosts": distinct_hosts,
        "this_host_matches": this_host,
        "rarity": rarity,
        "hosts": [{"host": r["host"], "count": r["cnt"]} for r in host_rows],
    }


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _avg(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 2) if values else None


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    s = sorted(values)
    mid = len(s) // 2
    return round((s[mid - 1] + s[mid]) / 2.0, 2) if len(s) % 2 == 0 else round(s[mid], 2)


@app.get("/api/metrics", dependencies=[Depends(require_token)])
def get_metrics(since_hours: int = Query(default=168, ge=0, le=8760)):
    cutoff = _iso(_utcnow() - timedelta(hours=since_hours)) if since_hours > 0 else ""
    with _db() as connection:
        if cutoff:
            total_events = connection.execute(
                "SELECT COUNT(*) FROM events WHERE event_time >= ?", (cutoff,)
            ).fetchone()[0]
            alert_rows = connection.execute(
                """SELECT a.*, e.event_time, e.host, e.sender
                   FROM alerts a JOIN events e ON e.id = a.event_id
                   WHERE a.created_at >= ?""",
                (cutoff,),
            ).fetchall()
            tuning_rows = connection.execute(
                "SELECT target, COUNT(*) AS cnt FROM audit_log WHERE action='rule_tuned' AND timestamp >= ? GROUP BY target",
                (cutoff,),
            ).fetchall()
        else:
            total_events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            alert_rows = connection.execute(
                """SELECT a.*, e.event_time, e.host, e.sender
                   FROM alerts a JOIN events e ON e.id = a.event_id"""
            ).fetchall()
            tuning_rows = connection.execute(
                "SELECT target, COUNT(*) AS cnt FROM audit_log WHERE action='rule_tuned' GROUP BY target"
            ).fetchall()
        rules = _rule_rows(connection)

    tuning_counts = {r["target"]: r["cnt"] for r in tuning_rows}
    mttd_vals: list[float] = []
    mttf_vals: list[float] = []
    mttr_vals: list[float] = []
    open_ct = escalated_ct = fp_ct = closed_other_ct = forwarded_ct = failed_fwd_ct = 0
    host_counts: dict[str, int] = {}
    sender_counts: dict[str, int] = {}
    rule_buckets: dict[str, dict[str, Any]] = {}
    for r in rules:
        rule_buckets[r["name"]] = {
            "rule_id": r["rule_id"],
            "rule_name": r["name"],
            "severity": r["severity"],
            "enabled": r["enabled"],
            "is_tuned": r["is_tuned"],
            "total_alerts": 0,
            "open": 0,
            "escalated_tp": 0,
            "benign_fp": 0,
            "closed_other": 0,
            "mttd": [],
            "mttr": [],
            "tuning_changes": tuning_counts.get(r["name"], 0),
        }

    for row in alert_rows:
        st = row["status"]
        rname = row["rule_name"]
        bucket = rule_buckets.setdefault(
            rname,
            {
                "rule_id": "CUSTOM",
                "rule_name": rname,
                "severity": "MEDIUM",
                "enabled": True,
                "is_tuned": False,
                "total_alerts": 0,
                "open": 0,
                "escalated_tp": 0,
                "benign_fp": 0,
                "closed_other": 0,
                "mttd": [],
                "mttr": [],
                "tuning_changes": tuning_counts.get(rname, 0),
            },
        )
        bucket["total_alerts"] += 1
        if st == "OPEN":
            open_ct += 1
            bucket["open"] += 1
        elif st == "ESCALATED":
            escalated_ct += 1
            bucket["escalated_tp"] += 1
        elif st == "CLOSED_BENIGN_FP":
            fp_ct += 1
            bucket["benign_fp"] += 1
        else:
            closed_other_ct += 1
            bucket["closed_other"] += 1

        if row["forward_status"] == "FORWARDED":
            forwarded_ct += 1
        elif row["forward_status"] == "FAILED":
            failed_fwd_ct += 1

        ev_dt = _parse_iso_dt(row["event_time"])
        cr_dt = _parse_iso_dt(row["created_at"])
        fw_dt = _parse_iso_dt(row["forwarded_at"])
        cl_dt = _parse_iso_dt(row["closed_at"])
        if ev_dt and cr_dt:
            diff = max(0.0, (cr_dt - ev_dt).total_seconds())
            mttd_vals.append(diff)
            bucket["mttd"].append(diff)
        if cr_dt and fw_dt:
            mttf_vals.append(max(0.0, (fw_dt - cr_dt).total_seconds()))
        if cr_dt and cl_dt and st != "OPEN":
            diff = max(0.0, (cl_dt - cr_dt).total_seconds())
            mttr_vals.append(diff)
            bucket["mttr"].append(diff)

        if row["host"]:
            host_counts[row["host"]] = host_counts.get(row["host"], 0) + 1
        if row["sender"]:
            sender_counts[row["sender"]] = sender_counts.get(row["sender"], 0) + 1

    total_alerts = len(alert_rows)
    resolved_labeled = escalated_ct + fp_ct
    precision_pct = round((escalated_ct / resolved_labeled) * 100.0, 1) if resolved_labeled else None
    fp_rate_pct = round((fp_ct / resolved_labeled) * 100.0, 1) if resolved_labeled else None
    alert_ratio_pct = round((total_alerts / total_events) * 100.0, 2) if total_events else None
    fwd_rate_pct = round((forwarded_ct / total_alerts) * 100.0, 1) if total_alerts else None

    by_rule = []
    for b in rule_buckets.values():
        lab = b["escalated_tp"] + b["benign_fp"]
        by_rule.append(
            {
                "rule_id": b["rule_id"],
                "rule_name": b["rule_name"],
                "severity": b["severity"],
                "enabled": b["enabled"],
                "is_tuned": b["is_tuned"],
                "total_alerts": b["total_alerts"],
                "open": b["open"],
                "escalated_tp": b["escalated_tp"],
                "benign_fp": b["benign_fp"],
                "precision_pct": round((b["escalated_tp"] / lab) * 100.0, 1) if lab else None,
                "fp_rate_pct": round((b["benign_fp"] / lab) * 100.0, 1) if lab else None,
                "avg_mttd_s": _avg(b["mttd"]),
                "avg_mttr_s": _avg(b["mttr"]),
                "tuning_changes": b["tuning_changes"],
            }
        )
    by_rule.sort(key=lambda x: x["rule_id"])

    return {
        "since_hours": since_hours,
        "summary": {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_ct,
            "closed_alerts": total_alerts - open_ct,
            "escalated_tp": escalated_ct,
            "benign_fp": fp_ct,
            "closed_other": closed_other_ct,
            "forwarded_alerts": forwarded_ct,
            "failed_forwards": failed_fwd_ct,
            "auto_forward_rate_pct": fwd_rate_pct,
            "alert_to_event_ratio_pct": alert_ratio_pct,
            "precision_pct": precision_pct,
            "fp_rate_pct": fp_rate_pct,
            "mttd_seconds": _avg(mttd_vals),
            "mttd_median_seconds": _median(mttd_vals),
            "mttf_seconds": _avg(mttf_vals),
            "mttr_seconds": _avg(mttr_vals),
            "mttr_median_seconds": _median(mttr_vals),
            "total_rules": len(rules),
            "enabled_rules": sum(1 for r in rules if r["enabled"]),
            "tuned_rules": sum(1 for r in rules if r["is_tuned"]),
            "rule_tuning_changes": sum(tuning_counts.values()),
        },
        "by_rule": by_rule,
        "top_hosts": [
            {"host": h, "count": c}
            for h, c in sorted(host_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
        ],
        "top_senders": [
            {"sender": s, "count": c}
            for s, c in sorted(sender_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
        ],
    }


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
                "forward_status": row["forward_status"],
                "triage_case_id": row["triage_case_id"],
                "forwarded_at": row["forwarded_at"],
                "forward_error": row["forward_error"],
            }
            for row in rows
        ]
    }


def _apply_tuning(rule_name: str, current: dict[str, Any], proposed: str) -> tuple[dict[str, Any], bool]:
    updated = json.loads(json.dumps(current))
    normalized = proposed.lower()
    if rule_name == EMAIL_RULE:
        supported = [
            field for field in ("has_link", "has_attachment", "spf_dmarc_fail")
            if field in normalized
        ]
        if supported:
            updated["required_any"] = supported
            return updated, True

    # Generic structured exclusion parser across ALL detection rules
    exclusion: dict[str, str] = {}
    if rule_name == PROCESS_RULE and "svchost.exe" in normalized and "-k wsappx" in normalized:
        exclusion = {"process_name": "svchost.exe", "command_line_contains": "-k wsappx"}
    else:
        field_patterns = (
            ("process_name", r'\b(?:process\.name|process_name|image)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
            ("parent_process", r'\b(?:process\.parent\.name|parent_process|parentimage)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
            ("source_image", r'\b(?:source_image|sourceimage)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
            ("target_image", r'\b(?:target_image|targetimage)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
            ("command_line_contains", r'\b(?:process\.command_line|command_line|commandline)\s*(?:=|:|like)\s*["\']\*?%?([^"\'%*]+)\*?%?["\']'),
            ("host", r'\b(?:host\.name|host|hostname)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
            ("user", r'\b(?:user\.name|user)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
            ("sender", r'\b(?:sender|from)\s*(?:=|:)\s*["\']([^"\']+)["\']'),
        )
        for key, pat in field_patterns:
            m = re.search(pat, proposed, re.I)
            if m and m.group(1).strip():
                val = m.group(1).strip()
                if key in {"process_name", "parent_process", "source_image", "target_image"}:
                    val = _basename(val)
                exclusion[key] = val[:200]
    if exclusion:
        ex_list = updated.setdefault("exclusions", [])
        if exclusion not in ex_list:
            ex_list.append(exclusion)
            return updated, True
        return updated, False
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
            "previous_tuning": current,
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


@app.post("/api/rules/{rule_name}/toggle", dependencies=[Depends(require_token)])
def toggle_rule(rule_name: str):
    with _db() as connection:
        row = connection.execute("SELECT * FROM rules WHERE rule_name=?", (rule_name,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        new_enabled = 0 if row["enabled"] else 1
        now = _iso()
        connection.execute(
            "UPDATE rules SET enabled=?, updated_at=? WHERE rule_name=?",
            (new_enabled, now, rule_name),
        )
        _record_audit(
            connection,
            "rule_toggled",
            rule_name,
            "splunk-ui",
            {"enabled": bool(new_enabled)},
        )
    return {"status": "UPDATED", "rule": rule_name, "enabled": bool(new_enabled), "updated_at": now}


@app.post("/api/rules/{rule_name}/reset-tuning", dependencies=[Depends(require_token)])
def reset_rule_tuning(rule_name: str):
    empty_tuning = {"required_any": [], "exclusions": []}
    with _db() as connection:
        row = connection.execute("SELECT * FROM rules WHERE rule_name=?", (rule_name,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        previous = json.loads(row["tuning_json"])
        now = _iso()
        connection.execute(
            "UPDATE rules SET tuning_json=?, proposed_condition='', updated_at=? WHERE rule_name=?",
            (json.dumps(empty_tuning), now, rule_name),
        )
        _record_audit(
            connection,
            "rule_tuning_reset",
            rule_name,
            "splunk-ui",
            {"previous_tuning": previous, "tuning": empty_tuning},
        )
    return {"status": "RESET", "rule": rule_name, "tuning": empty_tuning, "updated_at": now}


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
def list_audit(
    limit: int = Query(default=50, ge=1, le=MAX_SEARCH_LIMIT),
    category: str | None = Query(default=None),
):
    with _db() as connection:
        if category == "rules":
            placeholders = ",".join("?" for _ in RULE_AUDIT_ACTIONS)
            rows = connection.execute(
                f"SELECT * FROM audit_log WHERE action IN ({placeholders}) ORDER BY id DESC LIMIT ?",
                (*RULE_AUDIT_ACTIONS, limit),
            ).fetchall()
        else:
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
    details["host.name"] = _event_host({}, event if isinstance(event, dict) else {})
    details.setdefault("sender", _text(_first(event, "sender", "email.sender", "from"), 320))
    details.setdefault("recipient", _text(_first(event, "recipient", "email.recipient", "to"), 320))
    details.setdefault("subject", _text(_first(event, "subject", "email.subject"), 500))
    details.setdefault("process.name", _basename(_first(event, "process.name", "process_name", "Image", "NewProcessName")))
    details.setdefault("process.parent.name", _basename(_first(event, "process.parent.name", "parent_process", "ParentImage", "ParentProcessName")))
    details.setdefault("process.command_line", _text(_first(event, "process.command_line", "command_line", "CommandLine", "ProcessCommandLine"), 2000))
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
    try:
        result = await _forward_alert_to_triage(
            alert_id,
            row["rule_name"],
            row["event_json"],
            row["event_time"],
            async_mode=False,
            actor="splunk-light",
        )
    except (httpx.HTTPError, ValueError) as exc:
        err = f"{type(exc).__name__}: {str(exc)[:200]}"
        with _db() as connection:
            connection.execute(
                "UPDATE alerts SET forward_status='FAILED', forward_error=? WHERE alert_id=?",
                (err, alert_id),
            )
        raise HTTPException(status_code=502, detail=f"Triage forward failed: {type(exc).__name__}") from exc
    return {"status": "forwarded", "alert_id": alert_id, "triage": result}


@app.post("/api/forward-open-alerts", dependencies=[Depends(require_token)])
async def forward_open_alerts(include_forwarded: bool = True):
    summary = await _forward_pending_alerts(include_already_forwarded=include_forwarded)
    return {
        "status": "ok",
        "forwarded_count": len(summary["forwarded"]),
        "failed_count": len(summary["failed"]),
        **summary,
    }
