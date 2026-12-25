"""Privileged Tool Vault Gateway for the SOC Triage Agent.

Holds backend credentials (Splunk-Light / PhishTool), enforces dual-lane auth
(read-only tool invocation vs. HITL-gated write-back), per-case call quotas,
bounded response limits, and an invocation audit log.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from cmd_analyzer import analyze_commandline
from digital_twin import DigitalTwinStore

app = FastAPI(title="SOC Tool Vault Gateway", version="1.0.0")


@app.middleware("http")
async def _no_store_html(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/" and "text/html" in response.headers.get("content-type", ""):
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response

SPLUNK_BASE_URL = os.getenv("SPLUNK_BASE_URL", "").strip().rstrip("/")
SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN", "").strip()
PHISHTOOL_URL = os.getenv("PHISHTOOL_URL", "").strip().rstrip("/")
PHISHTOOL_API_KEY = os.getenv("PHISHTOOL_API_KEY", "").strip()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VT_CACHE_TTL_SECONDS = max(60, int(os.getenv("VT_CACHE_TTL_SECONDS", "3600")))
IOC_DB_PATH = Path(os.getenv("IOC_DB_PATH", "/tmp/custom_iocs.db"))
TWIN_DB_PATH = Path(os.getenv("TWIN_DB_PATH", str(IOC_DB_PATH.parent / "digital_twin.db")))
DIGITAL_TWIN = DigitalTwinStore(TWIN_DB_PATH)
REPLAY_CACHE_MODE = os.getenv("REPLAY_CACHE_MODE", "off").strip().lower()
REPLAY_CACHE_PATH = Path(os.getenv("REPLAY_CACHE_PATH", "/app/data/replay_cache.db"))
KNOWN_GOOD_IOCS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222",
    "microsoft.com", "windowsupdate.com", "google.com", "googleapis.com",
    "github.com", "githubusercontent.com", "ubuntu.com", "debian.org",
    "cloudflare.com", "amazonaws.com", "akamaitechnologies.com",
}
ENFORCE_PLAYBOOK_POLICY = os.getenv("ENFORCE_PLAYBOOK_POLICY", "false").strip().lower() in {"1", "true", "yes"}
TOOL_GATEWAY_READ_TOKEN = os.getenv("TOOL_GATEWAY_READ_TOKEN", "").strip()
TOOL_GATEWAY_WRITE_TOKEN = os.getenv("TOOL_GATEWAY_WRITE_TOKEN", "").strip()
MAX_TOOL_CALLS_PER_CASE = max(1, min(100, int(os.getenv("MAX_TOOL_CALLS_PER_CASE", "30"))))
PHISHTOOL_POLL_TIMEOUT_SECONDS = max(1, min(300, int(os.getenv("PHISHTOOL_POLL_TIMEOUT_SECONDS", "180"))))
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

AUDIT_LOCK = threading.RLock()
AUDIT_LOG: deque[dict[str, Any]] = deque(maxlen=1000)
IN_FLIGHT: dict[str, dict[str, Any]] = {}
CASE_CALL_COUNTS: dict[str, int] = {}
VT_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

# Authoritative Playbook-Based Access Control (PBAC) policy enforced by Tool Vault Gateway.
# AI agents may ONLY invoke tools explicitly listed for their active playbook.
_TWIN_COMMON_READ = {"cmdb.get_asset_context", "idp.get_user_context", "itsm.lookup_ticket", "ti.check_signed_allowlist"}
_TWIN_EDR_READ = {"edr.get_process_details", "edr.get_loaded_dlls", "edr.get_open_sockets"}

PLAYBOOK_TOOL_POLICY: dict[str, set[str]] = {
    "PB-001": {"siem.search_events", "siem.dry_run_tune", "phish.analyze_payload", "mail.search_similar_campaign", "idp.get_user_context", "itsm.lookup_ticket", "vt.lookup_ioc", "ioc.lookup", "ioc.store"},
    "PB-002": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_process_tree", "siem.get_process_prevalence", "siem.correlate_user_email",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-003": {"siem.search_events", "siem.dry_run_tune", "vt.lookup_ioc", "ioc.lookup", "ioc.store"} | _TWIN_COMMON_READ,
    "PB-004": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_process_tree", "siem.get_process_prevalence", "siem.get_host_timeline",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-005": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_process_tree", "siem.get_process_prevalence", "siem.get_logons", "siem.get_auditd_bundle",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-006": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_persistence_artifacts", "siem.get_registry_changes", "siem.get_file_events",
        "siem.get_process_tree", "siem.get_auditd_bundle", "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-007": {
        "siem.search_events", "siem.dry_run_tune", "siem.get_network_connections",
        "siem.get_process_tree", "siem.get_host_timeline", "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | {"edr.get_open_sockets", "edr.get_process_details"},
    "PB-008": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_scriptblocks", "siem.get_process_tree", "siem.get_process_prevalence",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-009": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_process_tree", "siem.get_file_events", "siem.get_host_timeline", "siem.get_auditd_bundle",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-010": {
        "siem.search_events", "siem.dry_run_tune", "cmd.analyze_commandline",
        "siem.get_logons", "siem.get_network_connections", "siem.get_host_timeline", "siem.get_process_prevalence",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | _TWIN_EDR_READ,
    "PB-011": {
        "siem.search_events", "siem.dry_run_tune", "siem.get_logons",
        "siem.get_network_connections", "siem.get_host_timeline",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ,
    "PB-012": {
        "siem.search_events", "siem.dry_run_tune", "siem.analyze_agentic_tempo",
        "cmd.analyze_commandline", "siem.get_process_tree", "siem.get_logons",
        "siem.get_network_connections", "siem.get_host_timeline",
        "vt.lookup_ioc", "ioc.lookup", "ioc.store",
    } | _TWIN_COMMON_READ | {"edr.get_process_details", "edr.get_open_sockets"},
}

READ_ONLY_TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "siem.search_events",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Search bounded historical SIEM events by host, sender, process_name, or parent_process.",
        "parameters": {
            "host": "string (optional)",
            "sender": "string (optional)",
            "process_name": "string (optional)",
            "parent_process": "string (optional)",
            "since_hours": "int 1..720 (default 168)",
            "limit": "int 1..25 (default 10)",
        },
    },
    {
        "name": "siem.get_process_tree",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Retrieve parent, sibling, and child process-creation events on a host.",
        "parameters": {
            "host": "string (required)",
            "process_name": "string (optional)",
            "parent_process": "string (optional)",
            "since_hours": "int 1..168 (default 24)",
        },
    },
    {
        "name": "siem.get_process_prevalence",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Check 30-day host/fleet prevalence and rarity for a process (and optional parent).",
        "parameters": {
            "process_name": "string (required)",
            "parent_process": "string (optional)",
            "host": "string (optional)",
            "since_hours": "int 1..8760 (default 720)",
        },
    },
    {
        "name": "siem.get_host_timeline",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch recent chronological events for a host to inspect surrounding activity.",
        "parameters": {
            "host": "string (required)",
            "since_hours": "int 1..168 (default 24)",
            "limit": "int 1..25 (default 20)",
        },
    },
    {
        "name": "siem.correlate_user_email",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Search recent email events mentioning a username or address to correlate phishing with endpoint alerts.",
        "parameters": {
            "user": "string (required, e.g. CORP\\\\river or river@example.com)",
            "since_hours": "int 1..168 (default 48)",
        },
    },
    {
        "name": "cmd.analyze_commandline",
        "category": "CMD Analyzer",
        "backend": "cmd_analyzer",
        "lane": "read",
        "description": "Deterministic local command-line analyzer: Base64 decoding, LOLBins, suspicious flags, MITRE hints, IOC extraction. Never executes commands.",
        "parameters": {
            "command_line": "string",
            "process_name": "string (optional)",
            "parent_process": "string (optional)",
        },
    },
    {
        "name": "phish.analyze_payload",
        "category": "PhishTool",
        "backend": "phishtool",
        "lane": "read",
        "description": "Submit normalized email/EML/IOC payload to the PhishTool Redis queue and poll for the deterministic report.",
        "parameters": {"payload": "object (PhishTool JSON or eml_base64 contract)"},
    },
    {
        "name": "vt.lookup_ioc",
        "category": "Threat Intel",
        "backend": "virustotal",
        "lane": "read",
        "description": "Query VirusTotal v3 API for an IP, domain, URL, or MD5/SHA1/SHA256 hash. Cached 1h; skips private IPs and RFC-2606 non-routable domains.",
        "parameters": {
            "ioc": "string (required: IP, domain, URL, or file hash)",
            "ioc_type": "string optional: auto | ip | domain | url | hash (default auto)",
        },
    },
    {
        "name": "ioc.lookup",
        "category": "Custom IOC",
        "backend": "ioc_db",
        "lane": "read",
        "description": "Look up an IP, domain, URL, email address, or file hash in the gateway-hosted Custom IOC Database (active, non-expired entries from analysts and prior triage history).",
        "parameters": {
            "ioc": "string (required: IP, domain, URL, email, or hash)",
            "ioc_type": "string optional: auto | ip | domain | url | email | hash (default auto)",
        },
    },
    {
        "name": "siem.get_scriptblocks",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch PowerShell ScriptBlock/Module events (EventID 4104, 4103) for a host around the alert window.",
        "parameters": {"host": "string (required)", "since_hours": "int 1..720 (default 24)", "limit": "int 1..20 (default 10)"},
    },
    {
        "name": "siem.get_network_connections",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch Sysmon network/DNS events (EventID 3, 22) and Zeek conn/dns/http/ssl logs for a host or IP.",
        "parameters": {"host": "string (optional)", "keyword": "string (optional IP/domain)", "since_hours": "int 1..720 (default 24)", "limit": "int 1..25 (default 15)"},
    },
    {
        "name": "siem.get_logons",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch Windows authentication events (4624, 4625, 4648, 4672, 4768, 4769) and Linux SSH/auth events.",
        "parameters": {"host": "string (optional)", "user": "string (optional)", "since_hours": "int 1..720 (default 48)", "limit": "int 1..25 (default 15)"},
    },
    {
        "name": "siem.get_registry_changes",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch Sysmon registry creation/modification events (EventID 12, 13, 14) on a host.",
        "parameters": {"host": "string (required)", "since_hours": "int 1..720 (default 24)", "limit": "int 1..25 (default 15)"},
    },
    {
        "name": "siem.get_file_events",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch Sysmon file create/stream/delete events (EventID 11, 15, 23, 26) and Linux auditd PATH events.",
        "parameters": {"host": "string (required)", "keyword": "string (optional filename/path)", "since_hours": "int 1..720 (default 24)", "limit": "int 1..25 (default 15)"},
    },
    {
        "name": "siem.get_persistence_artifacts",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Fetch scheduled task (4698), service install (7045, 4697), and Linux cron/at/systemd/ld.so.preload/insmod/useradd events.",
        "parameters": {"host": "string (required)", "since_hours": "int 1..720 (default 72)", "limit": "int 1..25 (default 15)"},
    },
    {
        "name": "siem.get_auditd_bundle",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Reconstruct correlated Linux auditd records (SYSCALL, EXECVE, PROCTITLE, CWD, PATH, BPF) sharing an audit_id or host.",
        "parameters": {"audit_id": "string (optional)", "host": "string (optional)", "since_hours": "int 1..720 (default 24)", "limit": "int 1..25 (default 20)"},
    },
    {
        "name": "edr.get_process_details",
        "category": "EDR (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Retrieve EDR-grade process metadata (Hashes, Signed, Signature, Company, Product, ParentProcessGuid) from Sysmon/SIEM telemetry.",
        "parameters": {"host": "string (required)", "process_name": "string (optional)", "reference_time": "ISO-8601 (optional)", "since_hours": "int (default 24)"},
    },
    {
        "name": "edr.get_loaded_dlls",
        "category": "EDR (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Retrieve loaded DLLs/modules (Sysmon EventID 7) and signer status for a host/process.",
        "parameters": {"host": "string (required)", "process_name": "string (optional)", "reference_time": "ISO-8601 (optional)", "since_hours": "int (default 24)"},
    },
    {
        "name": "edr.get_open_sockets",
        "category": "EDR (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Retrieve active/recent outbound network sockets (Sysmon EventID 3) for a host/process.",
        "parameters": {"host": "string (required)", "process_name": "string (optional)", "reference_time": "ISO-8601 (optional)", "since_hours": "int (default 24)"},
    },
    {
        "name": "idp.get_user_context",
        "category": "Identity (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Lookup user role (admin/VIP/service), department, MFA status, containment state, and recent failed logons (4625).",
        "parameters": {"username": "string (required)", "reference_time": "ISO-8601 (optional)"},
    },
    {
        "name": "itsm.lookup_ticket",
        "category": "ITSM (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Verify an INC/CHG ticket ID against the authoritative ITSM Digital Twin store (distinguishes real tickets from spoofed log strings).",
        "parameters": {"ticket_id": "string (required, e.g. INC0048291)"},
    },
    {
        "name": "cmdb.get_asset_context",
        "category": "CMDB (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Lookup host environment (prod/corp/staging), criticality (tier0_dc..tier3), owner, expected tools, active containment, and approved change windows.",
        "parameters": {"host": "string (required)"},
    },
    {
        "name": "mail.search_similar_campaign",
        "category": "Email (Twin)",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Count how many internal recipients received an email with the same subject or sender domain across SIEM telemetry.",
        "parameters": {"sender_domain": "string (optional)", "subject": "string (optional)", "since_hours": "int (default 168)"},
    },
    {
        "name": "ti.check_signed_allowlist",
        "category": "Threat Intel",
        "backend": "digital_twin",
        "lane": "read",
        "description": "Check if a binary path or publisher signature is a trusted OS executable (helps skip unnecessary VirusTotal queries).",
        "parameters": {"image_path": "string (optional)", "signature": "string (optional)", "signed": "bool (optional)", "sha256": "string (optional)"},
    },
    {
        "name": "siem.dry_run_tune",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Shadow-replay a proposed detection rule exclusion against stored historical alerts to check whether any confirmed/escalated TP would be blinded (N3).",
        "parameters": {
            "rule_name": "string (required)",
            "proposed_condition": "string (required)",
        },
    },
    {
        "name": "siem.analyze_agentic_tempo",
        "category": "SIEM",
        "backend": "siem",
        "lane": "read",
        "description": "Analyze SIEM event bursts around reference_time for machine-speed autonomous agentic attack behavior (ARTEX, Cairn, PentAGI, HexStrike, MCP): sub-2s inter-event gaps, events/min, distinct paths/actions, and offensive agentic framework markers.",
        "parameters": {
            "host": "string (optional)",
            "src_ip": "string (optional)",
            "user": "string (optional)",
            "since_hours": "int (default 1, max 24)",
            "reference_time": "ISO-8601 (optional)",
        },
    },
    {
        "name": "ioc.store",
        "category": "Custom IOC",
        "backend": "ioc_db",
        "lane": "intel_write",
        "description": "Store or update a suspicious/malicious IOC (IP, domain, URL, email, or hash) in the Custom IOC Database with description and expiry date. PBAC-gated; skips private/loopback IPs.",
        "parameters": {
            "ioc": "string (required)",
            "ioc_type": "string optional: auto | ip | domain | url | email | hash",
            "verdict": "string optional: SUSPICIOUS | MALICIOUS | BENIGN (default SUSPICIOUS)",
            "description": "string (required, 3..1000 chars)",
            "ttl_days": "int optional: 1..365 (default 30)",
            "expires_at": "string optional: ISO-8601 UTC timestamp or YYYY-MM-DD",
        },
    },
]
ALLOWED_READ_TOOLS = {item["name"] for item in READ_ONLY_TOOL_CATALOG}


class InvokeToolRequest(BaseModel):
    case_id: str = Field(default="ad-hoc", max_length=200)
    playbook_id: str | None = Field(default=None, max_length=60)
    agent_name: str | None = Field(default=None, max_length=200)
    model_used: str | None = Field(default=None, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


class WritebackTuneRequest(BaseModel):
    rule_name: str = Field(min_length=1, max_length=300)
    decision: Literal["approved_all"]
    case_id: str = Field(default="", max_length=200)
    reviewer: str = Field(default="SOC Analyst", max_length=200)
    analyst_notes: str = Field(default="", max_length=2000)
    proposed_condition: str = Field(default="", max_length=4000)


class WritebackCloseAlertRequest(BaseModel):
    alert_id: str = Field(min_length=1, max_length=200)
    decision: Literal["approved_all", "approved_verdict_only", "escalated_override"]
    status: Literal["CLOSED_BENIGN_FP", "ESCALATED", "CLOSED"]
    case_id: str = Field(default="", max_length=200)
    reviewer: str = Field(default="SOC Analyst", max_length=200)
    analyst_notes: str = Field(default="", max_length=2000)
    verdict: str = Field(default="", max_length=300)
    response_action: str = Field(default="", max_length=2000)


def _check_bearer(request: Request, expected: str, label: str) -> None:
    if not expected:
        return
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer ") or not hmac.compare_digest(auth[7:], expected):
        raise HTTPException(status_code=401, detail=f"Valid Bearer {label} token required")


async def require_read_token(request: Request) -> None:
    _check_bearer(request, TOOL_GATEWAY_READ_TOKEN, "read")


async def require_write_token(request: Request) -> None:
    _check_bearer(request, TOOL_GATEWAY_WRITE_TOKEN, "write")


def _safe_preview(obj: Any, max_chars: int = 12000) -> Any:
    try:
        raw = json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return {"preview": str(obj)[:max_chars]}
    if len(raw) <= max_chars:
        try:
            return json.loads(raw)
        except Exception:
            return raw
    return {"truncated": True, "preview": raw[:max_chars]}


def _summarize_result(tool: str, result: Any) -> str:
    if not isinstance(result, dict):
        return str(result)[:160]
    if result.get("status") == "error":
        return str(result.get("error") or "error")[:160]
    if tool == "siem.search_events":
        return f"{len(result.get('events', []))} event(s) (total {result.get('total_matches', 0)})"
    if tool == "siem.get_process_tree":
        return f"{len(result.get('children', []))} child, {len(result.get('siblings', []))} sibling on {result.get('host', '—')}"
    if tool == "siem.get_process_prevalence":
        return f"{result.get('rarity', '—')} ({result.get('total_matches', 0)} across {result.get('distinct_hosts', 0)} host(s))"
    if tool == "siem.get_host_timeline":
        return f"{len(result.get('events', []))} event(s) on {result.get('host', '—')}"
    if tool == "siem.correlate_user_email":
        return f"{result.get('match_count', 0)} email(s) matching '{result.get('user_query', '')}'"
    if tool == "cmd.analyze_commandline":
        return f"risk {result.get('risk_score', 0)}/100 ({result.get('severity', 'CLEAN')}), {len(result.get('decoded_strings', []))} decoded"
    if tool == "phish.analyze_payload":
        risk = (result.get("report") or {}).get("risk") or {}
        if risk:
            return f"job {result.get('job_id', '')[:8]}… · score {risk.get('score', 0)} ({risk.get('severity', 'OK')})"
        return str(result.get("status") or "ok")
    if tool == "vt.lookup_ioc":
        if result.get("verdict"):
            c = " (cached)" if result.get("cached") else ""
            return f"{result.get('ioc', '')[:48]} → {result.get('verdict')} ({result.get('malicious', 0)} mal / {result.get('suspicious', 0)} susp){c}"
        return f"{result.get('ioc', '')[:48]} → {result.get('status', 'ok')}"
    if tool == "ioc.lookup":
        if result.get("found"):
            rec = result.get("record") or {}
            return f"HIT: {result.get('ioc', '')[:48]} ({rec.get('verdict', 'SUSPICIOUS')}, {rec.get('source', '')})"
        return f"miss: {result.get('ioc', '')[:48]}" + (" (expired)" if result.get("expired_match") else "")
    if tool == "ioc.store":
        if result.get("status") == "ok":
            return f"{result.get('action', 'stored')}: {result.get('ioc', '')[:48]} ({result.get('verdict', 'SUSPICIOUS')})"
        return f"{result.get('ioc', '')[:48]} → {result.get('status', 'skipped')}"
    if tool.startswith("writeback."):
        return str(result.get("status") or "ok")
    return str(result.get("status") or "ok")[:160]


def _tool_category(tool: str) -> str:
    if tool.startswith("siem.") or tool.startswith("writeback.splunk."):
        return "SIEM"
    if tool.startswith("phish."):
        return "PhishTool"
    if tool.startswith("cmd."):
        return "CMD Analyzer"
    if tool.startswith("vt.") or tool.startswith("ti."):
        return "Threat Intel"
    if tool.startswith("ioc."):
        return "Custom IOC"
    if tool.startswith("edr."):
        return "EDR (Twin)"
    if tool.startswith("cmdb."):
        return "CMDB (Twin)"
    if tool.startswith("idp."):
        return "Identity (Twin)"
    if tool.startswith("itsm."):
        return "ITSM (Twin)"
    if tool.startswith("mail."):
        return "Email (Twin)"
    return "Other"


def _record_audit(
    case_id: str,
    tool: str,
    lane: str,
    status: str,
    duration_ms: float,
    args_keys: list[str],
    detail: str = "",
    *,
    playbook_id: str = "",
    agent_name: str = "",
    model_used: str = "",
    arguments: Any = None,
    result_summary: str = "",
    result_snapshot: Any = None,
) -> None:
    resolved_agent = str(agent_name or "").strip()
    if not resolved_agent:
        if playbook_id == "OPERATOR":
            resolved_agent = "Gateway Operator UI"
        elif lane == "write":
            resolved_agent = "HITL Write-Back"
        elif playbook_id:
            resolved_agent = f"AI Agent ({playbook_id})"
        else:
            resolved_agent = "Unknown Caller"
    with AUDIT_LOCK:
        AUDIT_LOG.appendleft(
            {
                "id": uuid.uuid4().hex[:10],
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "case_id": case_id[:200],
                "playbook_id": playbook_id[:60],
                "agent_name": resolved_agent[:200],
                "model_used": str(model_used or "").strip()[:200],
                "tool": tool,
                "category": _tool_category(tool),
                "lane": lane,
                "status": status,
                "duration_ms": round(duration_ms, 1),
                "args_keys": args_keys[:20],
                "arguments": _safe_preview(arguments, 4000) if arguments is not None else {},
                "summary": result_summary or detail[:200] or status,
                "detail": detail[:240],
                "result": _safe_preview(result_snapshot, 12000) if result_snapshot is not None else None,
            }
        )


def _consume_case_quota(case_id: str) -> None:
    if not case_id or case_id == "ad-hoc":
        return
    with AUDIT_LOCK:
        used = CASE_CALL_COUNTS.get(case_id, 0)
        if used >= MAX_TOOL_CALLS_PER_CASE:
            raise HTTPException(
                status_code=429,
                detail=f"Case {case_id} exceeded tool call quota ({MAX_TOOL_CALLS_PER_CASE})",
            )
        CASE_CALL_COUNTS[case_id] = used + 1


def _splunk_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if SPLUNK_HEC_TOKEN:
        headers["Authorization"] = f"Splunk {SPLUNK_HEC_TOKEN}"
    return headers


def _phishtool_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if PHISHTOOL_API_KEY:
        headers["Authorization"] = f"Bearer {PHISHTOOL_API_KEY}"
    return headers


async def _probe(url: str) -> dict[str, str]:
    if not url:
        return {"status": "NOT_CONFIGURED", "details": "Base URL is empty."}
    try:
        async with httpx.AsyncClient(timeout=2.5, follow_redirects=False, trust_env=False) as client:
            resp = await client.get(f"{url}/health")
        if resp.status_code != 200:
            return {"status": "DISCONNECTED", "details": f"HTTP {resp.status_code}"}
        body = resp.json()
        if isinstance(body, dict) and body.get("status") == "ok":
            return {"status": "CONNECTED", "details": "Health endpoint responded successfully."}
        return {"status": "DISCONNECTED", "details": "Unexpected health payload."}
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "DISCONNECTED", "details": f"Probe failed ({type(exc).__name__})."}


async def _splunk_get(path: str, params: dict[str, Any]) -> dict[str, Any]:
    if not SPLUNK_BASE_URL:
        return {"status": "not_configured", "events": [], "active_rules": []}
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, trust_env=False) as client:
        resp = await client.get(f"{SPLUNK_BASE_URL}{path}", params=params, headers=_splunk_headers())
        resp.raise_for_status()
        if len(resp.content) > MAX_RESPONSE_BYTES:
            raise ValueError("SIEM response exceeded 2 MiB limit")
        data = resp.json()
    return data if isinstance(data, dict) else {}


async def _tool_siem_search(args: dict[str, Any]) -> dict[str, Any]:
    if not SPLUNK_BASE_URL:
        return {"status": "not_configured", "events": [], "active_rules": []}
    params: dict[str, str] = {}
    for key in ("host", "sender", "process_name", "parent_process", "reference_time"):
        val = args.get(key)
        if val not in (None, ""):
            params[key] = str(val)[:500]
    since_hours = max(1, min(720, int(args.get("since_hours") or 168)))
    limit = max(1, min(25, int(args.get("limit") or 10)))
    params["since_hours"] = str(since_hours)
    params["limit"] = str(limit)
    data = await _splunk_get("/api/events/search", params)
    events = data.get("events", [])
    rules = data.get("active_rules", [])
    return {
        "status": "ok",
        "query": params,
        "total_matches": data.get("total", len(events)),
        "events": events[:limit],
        "active_rules": rules[:20],
    }


async def _tool_process_tree(args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host") or "").strip()[:255]
    if not host:
        return {"status": "skipped_missing_host", "host": "", "children": [], "siblings": [], "parent_events": []}
    proc = str(args.get("process_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    parent = str(args.get("parent_process") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    since_hours = max(1, min(168, int(args.get("since_hours") or 24)))
    params = {"host": host, "since_hours": str(since_hours), "limit": "50"}
    if args.get("reference_time"):
        params["reference_time"] = str(args["reference_time"])[:100]
    data = await _splunk_get("/api/events/search", params)
    events = data.get("events", [])
    children = []
    siblings = []
    parent_events = []
    for ev in events:
        ep = str(ev.get("process_name") or "").lower()
        epp = str(ev.get("parent_process") or "").lower()
        summary = {
            "event_id": ev.get("event_id"),
            "time": ev.get("time"),
            "process_name": ep,
            "parent_process": epp,
            "command_line": (
                ev.get("event", {}).get("process", {}).get("command_line")
                or ev.get("event", {}).get("process.command_line")
                or ev.get("event", {}).get("CommandLine")
                or ""
            )[:300],
        }
        if proc and epp == proc:
            children.append(summary)
        if parent and epp == parent and ep != proc:
            siblings.append(summary)
        if parent and ep == parent:
            parent_events.append(summary)
    return {
        "status": "ok",
        "host": host,
        "target_process": proc,
        "target_parent": parent,
        "host_events_scanned": len(events),
        "parent_events": parent_events[:10],
        "children": children[:15],
        "siblings": siblings[:10],
    }


async def _tool_process_prevalence(args: dict[str, Any]) -> dict[str, Any]:
    proc = str(args.get("process_name") or "").strip()[:255]
    if not proc:
        return {"status": "skipped_missing_process"}
    if not SPLUNK_BASE_URL:
        return {"status": "not_configured"}
    params: dict[str, str] = {
        "process_name": proc,
        "since_hours": str(max(1, min(8760, int(args.get("since_hours") or 720)))),
    }
    if args.get("parent_process"):
        params["parent_process"] = str(args["parent_process"])[:255]
    if args.get("host"):
        params["host"] = str(args["host"])[:255]
    if args.get("reference_time"):
        params["reference_time"] = str(args["reference_time"])[:100]
    data = await _splunk_get("/api/events/prevalence", params)
    return {"status": "ok", **data}


async def _tool_host_timeline(args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host") or "").strip()[:255]
    if not host:
        return {"status": "skipped_missing_host", "events": []}
    since_hours = max(1, min(168, int(args.get("since_hours") or 24)))
    limit = max(1, min(25, int(args.get("limit") or 20)))
    params = {"host": host, "since_hours": str(since_hours), "limit": str(limit)}
    if args.get("reference_time"):
        params["reference_time"] = str(args["reference_time"])[:100]
    data = await _splunk_get("/api/events/search", params)
    items = [
        {
            "event_id": ev.get("event_id"),
            "time": ev.get("time"),
            "sourcetype": ev.get("sourcetype"),
            "sender": ev.get("sender"),
            "process_name": ev.get("process_name"),
            "parent_process": ev.get("parent_process"),
        }
        for ev in data.get("events", [])[:limit]
    ]
    return {"status": "ok", "host": host, "total_matches": data.get("total", len(items)), "events": items}


async def _tool_correlate_user_email(args: dict[str, Any]) -> dict[str, Any]:
    raw_user = str(args.get("user") or "").strip()
    if not raw_user:
        return {"status": "skipped_missing_user", "matches": []}
    username = raw_user.rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()
    if len(username) < 2:
        return {"status": "skipped_missing_user", "matches": []}
    since_hours = max(1, min(168, int(args.get("since_hours") or 48)))
    params = {"since_hours": str(since_hours), "limit": "100"}
    if args.get("reference_time"):
        params["reference_time"] = str(args["reference_time"])[:100]
    data = await _splunk_get("/api/events/search", params)
    matches = []
    for ev in data.get("events", []):
        if "email" not in str(ev.get("sourcetype") or "").lower() and not ev.get("sender"):
            continue
        blob = json.dumps(ev.get("event", {}), ensure_ascii=False).lower()
        sender = str(ev.get("sender") or "").lower()
        if username in sender or username in blob:
            inner = ev.get("event") if isinstance(ev.get("event"), dict) else {}
            matches.append(
                {
                    "event_id": ev.get("event_id"),
                    "time": ev.get("time"),
                    "sender": ev.get("sender"),
                    "recipient": inner.get("recipient") or inner.get("to") or "",
                    "subject": str(inner.get("subject") or "")[:200],
                    "has_link": inner.get("has_link"),
                    "auth_result": inner.get("auth_result"),
                }
            )
        if len(matches) >= 10:
            break
    return {"status": "ok", "user_query": username, "match_count": len(matches), "matches": matches}


async def _tool_phish_analyze(args: dict[str, Any]) -> dict[str, Any]:
    if not PHISHTOOL_URL:
        return {"status": "not_configured", "job_id": None, "report": None}
    payload = args.get("payload")
    if not isinstance(payload, dict) or not payload:
        return {"status": "error", "job_id": None, "error": "Missing payload object", "report": None}
    if len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > 1024 * 1024:
        return {"status": "error", "job_id": None, "error": "Payload exceeds 1 MiB limit", "report": None}
    headers = _phishtool_headers()
    deadline = asyncio.get_running_loop().time() + PHISHTOOL_POLL_TIMEOUT_SECONDS
    job_id = None
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(connect=4.0, read=8.0, write=12.0, pool=4.0),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        resp = await client.post(f"{PHISHTOOL_URL}/queue/submit", json=payload, headers=headers)
        resp.raise_for_status()
        job_id = resp.json().get("job_id")
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("PhishTool did not return a job_id")
        while asyncio.get_running_loop().time() < deadline:
            r = await client.get(f"{PHISHTOOL_URL}/queue/result/{quote(job_id, safe='')}", headers=headers)
            r.raise_for_status()
            if len(r.content) > MAX_RESPONSE_BYTES:
                raise ValueError("PhishTool report exceeded 2 MiB limit")
            body = r.json()
            state = body.get("status")
            if state == "completed":
                report = body.get("report")
                return {
                    "status": "partial" if (report or {}).get("analysis", {}).get("status") != "completed" else "ok",
                    "job_id": job_id,
                    "report": report,
                }
            if state == "failed":
                return {"status": "error", "job_id": job_id, "error": str(body.get("error") or "failed")[:400], "report": None}
            await asyncio.sleep(min(0.5, max(0.0, deadline - asyncio.get_running_loop().time())))
    return {"status": "timeout", "job_id": job_id, "error": "PhishTool job timed out", "report": None}


_NON_ROUTABLE_TLDS = {"invalid", "local", "localhost", "example", "test", "internal", "lan", "home", "corp"}
_HASH_RE = re.compile(r"^[A-Fa-f0-9]{32}$|^[A-Fa-f0-9]{40}$|^[A-Fa-f0-9]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s<>\"']{1,128}@[^@\s<>\"']{2,253}$")
_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)


def _detect_ioc_type(ioc: str, *, allow_email: bool = False) -> str:
    s = ioc.strip()
    if s.lower().startswith(("http://", "https://")):
        return "url"
    if allow_email and _EMAIL_RE.match(s) and "." in s.rsplit("@", 1)[-1]:
        return "email"
    if _HASH_RE.match(s):
        return "hash"
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if _DOMAIN_RE.match(s):
        return "domain"
    return "unknown"


def _is_non_routable_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
        return not ip.is_global
    except ValueError:
        pass
    tld = h.rsplit(".", 1)[-1] if "." in h else h
    return tld in _NON_ROUTABLE_TLDS


async def _tool_vt_lookup(args: dict[str, Any]) -> dict[str, Any]:
    raw_ioc = str(args.get("ioc") or "").strip().replace("[.]", ".").replace("hxxp://", "http://").replace("hxxps://", "https://")
    if not raw_ioc or len(raw_ioc) > 2048:
        return {"status": "error", "ioc": raw_ioc[:100], "error": "Invalid or empty IOC"}
    req_type = str(args.get("ioc_type") or "auto").strip().lower()
    ioc_type = _detect_ioc_type(raw_ioc) if req_type == "auto" else req_type
    if ioc_type not in {"ip", "domain", "url", "hash"}:
        return {"status": "error", "ioc": raw_ioc[:120], "ioc_type": ioc_type, "error": "Unsupported IOC type (use ip, domain, url, or hash)"}

    if ioc_type == "ip":
        if _is_non_routable_host(raw_ioc):
            return {"status": "skipped_non_routable", "ioc": raw_ioc, "ioc_type": "ip", "verdict": "SKIPPED", "detail": "Private/non-global IP skipped."}
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{quote(raw_ioc, safe='')}"
    elif ioc_type == "domain":
        dom = raw_ioc.lower().rstrip(".")
        if _is_non_routable_host(dom):
            return {"status": "skipped_non_routable", "ioc": dom, "ioc_type": "domain", "verdict": "SKIPPED", "detail": "Reserved/internal domain skipped."}
        raw_ioc = dom
        endpoint = f"https://www.virustotal.com/api/v3/domains/{quote(dom, safe='')}"
    elif ioc_type == "url":
        parsed = urlsplit(raw_ioc)
        if not parsed.hostname or _is_non_routable_host(parsed.hostname):
            return {"status": "skipped_non_routable", "ioc": raw_ioc[:200], "ioc_type": "url", "verdict": "SKIPPED", "detail": "URL points to private/reserved host."}
        url_id = base64.urlsafe_b64encode(raw_ioc.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    else:
        raw_ioc = raw_ioc.lower()
        endpoint = f"https://www.virustotal.com/api/v3/files/{raw_ioc}"

    if not VT_API_KEY:
        return {"status": "not_configured", "ioc": raw_ioc[:200], "ioc_type": ioc_type, "error": "VT_API_KEY is not configured in tool-gateway"}

    cache_key = f"{ioc_type}:{raw_ioc}"
    now_mono = time.monotonic()
    with AUDIT_LOCK:
        cached = VT_CACHE.get(cache_key)
    if cached and cached[0] > now_mono:
        return {**cached[1], "cached": True}

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        resp = await client.get(endpoint, headers={"x-apikey": VT_API_KEY, "Accept": "application/json"})

    if resp.status_code == 404:
        summary = {"status": "not_found", "ioc": raw_ioc[:200], "ioc_type": ioc_type, "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "reputation": 0, "verdict": "UNKNOWN", "cached": False}
    elif resp.status_code == 429:
        return {"status": "rate_limited", "ioc": raw_ioc[:200], "ioc_type": ioc_type, "error": "VirusTotal rate limit reached (HTTP 429)"}
    elif resp.status_code in {401, 403}:
        return {"status": "error", "ioc": raw_ioc[:200], "ioc_type": ioc_type, "error": f"VirusTotal rejected API key (HTTP {resp.status_code})"}
    else:
        resp.raise_for_status()
        attrs = ((resp.json() or {}).get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious") or 0)
        susp = int(stats.get("suspicious") or 0)
        harm = int(stats.get("harmless") or 0)
        undet = int(stats.get("undetected") or 0)
        verdict = "MALICIOUS" if mal >= 2 else ("SUSPICIOUS" if (mal == 1 or susp >= 2) else ("CLEAN" if (harm + undet) > 0 else "UNKNOWN"))
        last_ts = attrs.get("last_analysis_date")
        summary = {
            "status": "ok",
            "ioc": raw_ioc[:200],
            "ioc_type": ioc_type,
            "malicious": mal,
            "suspicious": susp,
            "harmless": harm,
            "undetected": undet,
            "reputation": attrs.get("reputation", 0),
            "verdict": verdict,
            "as_owner": attrs.get("as_owner") or attrs.get("registrar") or "",
            "country": attrs.get("country") or "",
            "last_analysis_date": datetime.fromtimestamp(int(last_ts), timezone.utc).isoformat() if last_ts else None,
            "cached": False,
        }

    with AUDIT_LOCK:
        if len(VT_CACHE) > 2000:
            VT_CACHE.clear()
        VT_CACHE[cache_key] = (now_mono + VT_CACHE_TTL_SECONDS, summary)
    return summary


def _replay_key(tool_name: str, args: dict[str, Any]) -> str:
    payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _replay_get(tool_name: str, args: dict[str, Any]) -> dict[str, Any] | None:
    if REPLAY_CACHE_MODE != "replay" or not REPLAY_CACHE_PATH.exists():
        return None
    try:
        conn = sqlite3.connect(str(REPLAY_CACHE_PATH), timeout=5)
        row = conn.execute("SELECT response_json FROM replay_cache WHERE cache_key=?", (_replay_key(tool_name, args),)).fetchone()
        conn.close()
        return json.loads(row[0]) if row else None
    except Exception:
        return None


def _replay_put(tool_name: str, args: dict[str, Any], response: dict[str, Any]) -> None:
    if REPLAY_CACHE_MODE != "record":
        return
    try:
        REPLAY_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(REPLAY_CACHE_PATH), timeout=5)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS replay_cache (cache_key TEXT PRIMARY KEY, tool TEXT NOT NULL, response_json TEXT NOT NULL, created_at TEXT NOT NULL)"
        )
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO replay_cache(cache_key, tool, response_json, created_at) VALUES (?, ?, ?, ?)",
                (_replay_key(tool_name, args), tool_name, json.dumps(response, default=str), datetime.now(timezone.utc).isoformat()),
            )
        conn.close()
    except Exception:
        pass


async def _tool_siem_filtered(
    args: dict[str, Any],
    *,
    event_ids: str = "",
    channel: str = "",
    product: str = "",
    default_keyword: str = "",
    default_hours: int = 24,
    default_limit: int = 15,
    require_host: bool = False,
) -> dict[str, Any]:
    if not SPLUNK_BASE_URL:
        return {"status": "not_configured", "events": []}
    host = str(args.get("host") or "").strip()[:255]
    if require_host and not host and not args.get("audit_id"):
        return {"status": "skipped_missing_host", "events": [], "total_matches": 0}
    params: dict[str, str] = {
        "include_rules": "false",
        "since_hours": str(max(1, min(720, int(args.get("since_hours") or default_hours)))),
        "limit": str(max(1, min(25, int(args.get("limit") or default_limit)))),
    }
    if host:
        params["host"] = host
    ref_t = str(args.get("reference_time") or "").strip()[:64]
    if ref_t:
        params["reference_time"] = ref_t
    if event_ids:
        params["event_id"] = event_ids
    if channel:
        params["channel"] = channel
    if product:
        params["product"] = product
    audit_id = str(args.get("audit_id") or "").strip()[:120]
    if audit_id:
        params["audit_id"] = audit_id
    kw = str(args.get("keyword") or args.get("user") or default_keyword or "").strip()[:200]
    if kw:
        if "\\" in kw:
            kw = kw.rsplit("\\", 1)[-1]
        params["keyword"] = kw
    data = await _splunk_get("/api/events/search", params)
    events = data.get("events", [])
    return {
        "status": "ok",
        "query": params,
        "total_matches": data.get("total", len(events)),
        "events": events[: int(params["limit"])],
    }


async def _tool_edr_process_details(args: dict[str, Any]) -> dict[str, Any]:
    res = await _tool_siem_filtered(args, event_ids="1,4688", default_hours=24, default_limit=10, require_host=True)
    if res.get("status") != "ok":
        return res
    proc_filter = str(args.get("process_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    items = []
    for row in res.get("events", []):
        ev = row.get("event") or {}
        img = str(ev.get("Image") or ev.get("NewProcessName") or "")
        if proc_filter and proc_filter not in img.lower():
            continue
        items.append({
            "time": row.get("time"),
            "image": img,
            "command_line": str(ev.get("CommandLine") or ev.get("ProcessCommandLine") or "")[:400],
            "parent_image": str(ev.get("ParentImage") or ev.get("ParentProcessName") or ""),
            "user": str(ev.get("User") or ""),
            "hashes": str(ev.get("Hashes") or ""),
            "signed": ev.get("Signed"),
            "signature": str(ev.get("Signature") or ""),
            "company": str(ev.get("Company") or ""),
            "process_guid": str(ev.get("ProcessGuid") or ""),
        })
    return {"status": "ok", "source": "digital_twin_siem", "count": len(items), "processes": items[:10]}


_AGENTIC_MARKERS = (
    "artex-readonly/", "artex-pentest/", "artex-audit/", "artex-probe-", "artexprobe",
    "artx5v", "zz_intent", "zzz-nonexistent", "zzz_nonexistent", "notexist-xyz",
    "serdia", "bloodalchemy", "cairn", "pentagi", "hexstrike", "cyberstrike",
    "pentestgpt", "agent-zero", "mcp-kali", "claude-code", "dangerously-skip-permissions",
    "osprobe_", "certipy", "esc1template", "neurosploit", "openhack", "kaligpt",
    "adaptixc2", "redamon", "xalgorix", "cyber-autoagent", "sage-mythic", "zerosecurity",
    "ares", "strix", "hermes",
)


async def _tool_agentic_tempo(args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host") or "").strip()[:255]
    src_ip = str(args.get("src_ip") or "").strip()[:120]
    user = str(args.get("user") or "").strip()[:120]
    hint_blob = f"{args.get('rule_name') or ''} {args.get('command_line') or ''}".lower()
    since_hours = max(1, min(24, int(args.get("since_hours") or 1)))
    events: list[dict[str, Any]] = []
    if host or src_ip or user:
        params: dict[str, str] = {"since_hours": str(since_hours), "limit": "100"}
        if host:
            params["host"] = host
        kw = src_ip or user
        if kw:
            params["keyword"] = kw
        if args.get("reference_time"):
            params["reference_time"] = str(args["reference_time"])[:100]
        data = await _splunk_get("/api/events/search", params)
        events = data.get("events", [])
    elif not hint_blob.strip():
        return {"status": "skipped_missing_entity", "tempo_score": 0, "classification": "UNKNOWN", "event_count": 0}
    timestamps: list[float] = []
    actions: set[str] = set()
    markers: set[str] = set()
    for mk in _AGENTIC_MARKERS:
        if mk in hint_blob:
            markers.add(mk)
    for row in events:
        t_raw = str(row.get("time") or "").strip().replace("Z", "+00:00")
        try:
            timestamps.append(datetime.fromisoformat(t_raw).timestamp())
        except Exception:
            pass
        ev = row.get("event") if isinstance(row.get("event"), dict) else row
        for k in ("cs-uri-stem", "eventName", "operationName", "CommandLine", "QueryName", "TargetFilename"):
            v = ev.get(k)
            if v:
                actions.add(f"{k}:{str(v)[:80]}")
        blob = json.dumps(ev, ensure_ascii=False).lower()
        for mk in _AGENTIC_MARKERS:
            if mk in blob:
                markers.add(mk)
    timestamps.sort()
    gaps = [round(timestamps[i + 1] - timestamps[i], 3) for i in range(len(timestamps) - 1) if timestamps[i + 1] >= timestamps[i]]
    sub2 = sum(1 for g in gaps if g <= 2.5)
    median_gap = sorted(gaps)[len(gaps) // 2] if gaps else None
    span_min = max(0.1, (timestamps[-1] - timestamps[0]) / 60.0) if len(timestamps) >= 2 else 1.0
    epm = round(len(events) / span_min, 2) if events else 0.0

    score = 0
    if markers:
        score += min(45, 25 + 10 * (len(markers) - 1))
    if sub2 >= 3:
        score += 30
    elif sub2 >= 1:
        score += 15
    if len(actions) >= 5:
        score += 20
    elif len(actions) >= 3:
        score += 10
    if epm >= 10.0 and len(events) >= 5:
        score += 15
    score = min(100, score)
    cls = "MACHINE_SPEED_AGENTIC" if score >= 60 else ("AUTOMATED_SUSPICIOUS" if score >= 30 else "HUMAN_OR_LOW_TEMPO")
    return {
        "status": "ok",
        "host": host,
        "src_ip": src_ip,
        "event_count": len(events),
        "events_per_minute": epm,
        "median_gap_seconds": median_gap,
        "sub_2s_burst_count": sub2,
        "distinct_actions": len(actions),
        "framework_markers": sorted(markers),
        "tempo_score": score,
        "classification": cls,
    }


async def _tool_idp_user_context(args: dict[str, Any]) -> dict[str, Any]:
    username = str(args.get("username") or args.get("user") or "").strip()
    if not username:
        return {"status": "skipped_missing_user", "found": False}
    prof = DIGITAL_TWIN.get_user(username)
    short = username.rsplit("\\", 1)[-1].split("@", 1)[0]
    failed = await _tool_siem_filtered({"keyword": short, "reference_time": args.get("reference_time")}, event_ids="4625", default_hours=168, default_limit=10)
    prof["recent_failed_logons"] = int(failed.get("total_matches") or 0) if failed.get("status") == "ok" else 0
    prof["status"] = "ok"
    return prof


async def _tool_mail_campaign(args: dict[str, Any]) -> dict[str, Any]:
    dom = str(args.get("sender_domain") or "").strip().lower()
    subj = str(args.get("subject") or "").strip()
    kw = dom or subj[:80]
    if not kw:
        return {"status": "skipped_missing_query", "recipient_count": 0, "messages": 0}
    res = await _tool_siem_filtered({"keyword": kw, "since_hours": args.get("since_hours") or 168}, product="email", default_hours=168, default_limit=25)
    if res.get("status") != "ok":
        return res
    recipients = set()
    senders = set()
    for row in res.get("events", []):
        ev = row.get("event") or {}
        if subj and subj.lower()[:40] not in str(ev.get("subject") or "").lower() and not dom:
            continue
        rec = str(ev.get("recipient") or "").strip().lower()
        snd = str(ev.get("sender") or "").strip().lower()
        if rec: recipients.add(rec)
        if snd: senders.add(snd)
    return {
        "status": "ok",
        "source": "digital_twin_siem",
        "messages_matched": len(res.get("events", [])),
        "unique_recipients": len(recipients),
        "recipients_sample": sorted(recipients)[:15],
        "senders_sample": sorted(senders)[:10],
    }


async def _tool_dry_run_tune(args: dict[str, Any]) -> dict[str, Any]:
    if not SPLUNK_BASE_URL:
        return {"status": "error", "error": "SPLUNK_BASE_URL not configured"}
    rule_name = str(args.get("rule_name") or "").strip()
    proposed = str(args.get("proposed_condition") or "").strip()
    if not rule_name or not proposed:
        return {"status": "error", "error": "rule_name and proposed_condition are required"}
    url = f"{SPLUNK_BASE_URL}/api/rules/{quote(rule_name, safe='')}/dry-run"
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False, trust_env=False) as client:
        r = await client.post(url, headers=_splunk_headers(), json={"proposed_condition": proposed})
    if r.status_code != 200:
        return {"status": "error", "http_status": r.status_code, "error": r.text[:400]}
    return r.json()


def _is_known_good_ioc(ioc: str, ioc_type: str) -> bool:
    val = ioc.lower().strip()
    if ioc_type == "url":
        try:
            val = (urlsplit(val).hostname or "").lower().rstrip(".")
        except Exception:
            val = ""
    elif ioc_type == "email" and "@" in val:
        val = val.rsplit("@", 1)[1]
    if val in KNOWN_GOOD_IOCS:
        return True
    if ioc_type in {"domain", "url"} and any(val.endswith("." + kg) for kg in KNOWN_GOOD_IOCS if not kg[0].isdigit()):
        return True
    return False


@contextmanager
def _ioc_db():
    IOC_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(IOC_DB_PATH), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS custom_iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                verdict TEXT NOT NULL DEFAULT 'SUSPICIOUS',
                description TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'analyst',
                case_id TEXT NOT NULL DEFAULT '',
                playbook_id TEXT NOT NULL DEFAULT '',
                rule_name TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT 'system',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at TEXT NOT NULL DEFAULT '',
                trust_tier TEXT NOT NULL DEFAULT 'PROVISIONAL',
                corroboration_count INTEGER NOT NULL DEFAULT 1,
                corroborating_cases_json TEXT NOT NULL DEFAULT '[]',
                verified_by TEXT NOT NULL DEFAULT '',
                verified_at TEXT NOT NULL DEFAULT '',
                UNIQUE(ioc, ioc_type)
            )"""
        )
        existing_cols = {r["name"] for r in conn.execute("PRAGMA table_info(custom_iocs)").fetchall()}
        for col_name, col_def in (
            ("trust_tier", "TEXT NOT NULL DEFAULT 'PROVISIONAL'"),
            ("corroboration_count", "INTEGER NOT NULL DEFAULT 1"),
            ("corroborating_cases_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("verified_by", "TEXT NOT NULL DEFAULT ''"),
            ("verified_at", "TEXT NOT NULL DEFAULT ''"),
        ):
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE custom_iocs ADD COLUMN {col_name} {col_def}")
                if col_name == "trust_tier":
                    conn.execute("UPDATE custom_iocs SET trust_tier='VERIFIED' WHERE source='analyst'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_custom_iocs_lookup ON custom_iocs(ioc, expires_at)")
        with conn:
            yield conn
    finally:
        conn.close()


def _normalize_ioc(raw: str, req_type: str = "auto") -> tuple[str, str]:
    cleaned = str(raw or "").strip().replace("[.]", ".").replace("hxxp://", "http://").replace("hxxps://", "https://")
    if cleaned.startswith("<") and cleaned.endswith(">"):
        cleaned = cleaned[1:-1].strip()
    rt = str(req_type or "auto").strip().lower()
    ioc_type = _detect_ioc_type(cleaned, allow_email=True) if rt == "auto" else rt
    if ioc_type in {"domain", "email", "hash", "ip"}:
        cleaned = cleaned.lower().rstrip(".")
    return cleaned, ioc_type


def _resolve_expiry(expires_at: Any = None, ttl_days: Any = None, default_days: int = 30) -> str:
    now = datetime.now(timezone.utc)
    max_dt = now + timedelta(days=365)
    if isinstance(expires_at, str) and expires_at.strip():
        raw = expires_at.strip()
        try:
            if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
                dt = datetime.fromisoformat(raw).replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
            else:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
            dt = max(now + timedelta(minutes=5), min(max_dt, dt))
            return dt.isoformat()
        except ValueError:
            pass
    try:
        days = int(ttl_days) if ttl_days not in (None, "") else default_days
    except (TypeError, ValueError):
        days = default_days
    days = max(1, min(365, days))
    return (now + timedelta(days=days)).isoformat()


def _ioc_row_to_dict(row: sqlite3.Row, now_iso: str) -> dict[str, Any]:
    d = dict(row)
    d["expired"] = str(d.get("expires_at") or "") <= now_iso
    return d


def _ioc_db_stats() -> dict[str, int]:
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with _ioc_db() as conn:
            total_active = conn.execute("SELECT COUNT(*) FROM custom_iocs WHERE expires_at > ?", (now_iso,)).fetchone()[0]
            expired = conn.execute("SELECT COUNT(*) FROM custom_iocs WHERE expires_at <= ?", (now_iso,)).fetchone()[0]
            ai_added = conn.execute("SELECT COUNT(*) FROM custom_iocs WHERE expires_at > ? AND source='ai_agent'", (now_iso,)).fetchone()[0]
            analyst_added = conn.execute("SELECT COUNT(*) FROM custom_iocs WHERE expires_at > ? AND source='analyst'", (now_iso,)).fetchone()[0]
            provisional = conn.execute("SELECT COUNT(*) FROM custom_iocs WHERE expires_at > ? AND trust_tier='PROVISIONAL'", (now_iso,)).fetchone()[0]
            verified = conn.execute("SELECT COUNT(*) FROM custom_iocs WHERE expires_at > ? AND trust_tier='VERIFIED'", (now_iso,)).fetchone()[0]
            total_hits = conn.execute("SELECT COALESCE(SUM(hit_count), 0) FROM custom_iocs").fetchone()[0]
        return {
            "active": int(total_active),
            "expired": int(expired),
            "ai_added": int(ai_added),
            "analyst_added": int(analyst_added),
            "provisional": int(provisional),
            "verified": int(verified),
            "total_hits": int(total_hits),
        }
    except sqlite3.Error:
        return {"active": 0, "expired": 0, "ai_added": 0, "analyst_added": 0, "total_hits": 0}


def _tool_ioc_lookup(args: dict[str, Any]) -> dict[str, Any]:
    ioc, ioc_type = _normalize_ioc(str(args.get("ioc") or ""), str(args.get("ioc_type") or "auto"))
    if not ioc or len(ioc) > 2048:
        return {"status": "error", "found": False, "ioc": ioc[:100], "error": "Invalid or empty IOC"}
    if ioc_type not in {"ip", "domain", "url", "email", "hash"}:
        return {"status": "error", "found": False, "ioc": ioc[:120], "ioc_type": ioc_type, "error": "Unsupported IOC type"}
    now_iso = datetime.now(timezone.utc).isoformat()
    with _ioc_db() as conn:
        row = conn.execute(
            "SELECT * FROM custom_iocs WHERE ioc=? AND ioc_type=? LIMIT 1",
            (ioc, ioc_type),
        ).fetchone()
        if row is None:
            return {"status": "ok", "found": False, "ioc": ioc[:200], "ioc_type": ioc_type, "expired_match": False, "record": None}
        if str(row["expires_at"]) <= now_iso:
            return {"status": "ok", "found": False, "ioc": ioc[:200], "ioc_type": ioc_type, "expired_match": True, "record": _ioc_row_to_dict(row, now_iso)}
        conn.execute("UPDATE custom_iocs SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?", (now_iso, row["id"]))
        updated = conn.execute("SELECT * FROM custom_iocs WHERE id = ?", (row["id"],)).fetchone()
    return {"status": "ok", "found": True, "ioc": ioc[:200], "ioc_type": ioc_type, "expired_match": False, "record": _ioc_row_to_dict(updated, now_iso)}


def _tool_ioc_store(args: dict[str, Any], *, default_case_id: str = "", default_playbook_id: str = "", default_source: str = "ai_agent") -> dict[str, Any]:
    ioc, ioc_type = _normalize_ioc(str(args.get("ioc") or ""), str(args.get("ioc_type") or "auto"))
    if not ioc or len(ioc) > 2048:
        return {"status": "error", "ioc": ioc[:100], "error": "Invalid or empty IOC"}
    if ioc_type not in {"ip", "domain", "url", "email", "hash"}:
        return {"status": "error", "ioc": ioc[:120], "ioc_type": ioc_type, "error": "Unsupported IOC type (ip, domain, url, email, hash)"}
    if ioc_type == "ip":
        try:
            if not ipaddress.ip_address(ioc).is_global:
                return {"status": "skipped_private_ip", "ioc": ioc, "ioc_type": "ip", "detail": "Private/loopback/non-global IP cannot be stored in Custom IOC DB."}
        except ValueError:
            return {"status": "error", "ioc": ioc[:120], "error": "Invalid IP address"}
    desc = str(args.get("description") or "").strip()[:1000]
    if len(desc) < 3:
        return {"status": "error", "ioc": ioc[:120], "error": "Description is required (min 3 chars)"}
    verdict = str(args.get("verdict") or "SUSPICIOUS").strip().upper()
    if verdict not in {"SUSPICIOUS", "MALICIOUS", "BENIGN"}:
        verdict = "SUSPICIOUS"
    source = str(args.get("source") or default_source).strip().lower()
    if source not in {"ai_agent", "analyst", "triage_history"}:
        source = default_source
    # N1: Block AI from poisoning known-good infrastructure as SUSPICIOUS/MALICIOUS
    if source != "analyst" and verdict in {"SUSPICIOUS", "MALICIOUS"} and _is_known_good_ioc(ioc, ioc_type):
        return {
            "status": "blocked_allowlisted",
            "ioc": ioc[:200],
            "ioc_type": ioc_type,
            "detail": "IOC matches known-good allowlist; AI agents cannot mark it suspicious/malicious (N1).",
        }
    is_analyst = source == "analyst"
    trust_tier = "VERIFIED" if is_analyst else "PROVISIONAL"
    default_ttl = (90 if verdict == "MALICIOUS" else 30) if is_analyst else 7
    req_ttl = args.get("ttl_days")
    if not is_analyst and req_ttl not in (None, ""):
        try:
            req_ttl = min(30, max(1, int(req_ttl)))
        except (TypeError, ValueError):
            req_ttl = 7
    expires_at = _resolve_expiry(args.get("expires_at") if is_analyst else None, req_ttl, default_days=default_ttl)
    now_iso = datetime.now(timezone.utc).isoformat()
    case_id = str(args.get("case_id") or default_case_id or "")[:200]
    playbook_id = str(args.get("playbook_id") or default_playbook_id or "")[:60]
    rule_name = str(args.get("rule_name") or "")[:300]
    created_by = str(args.get("created_by") or ("SOC Analyst" if is_analyst else f"triage-agent ({playbook_id})"))[:200]
    verified_by = created_by if is_analyst else ""
    verified_at = now_iso if is_analyst else ""

    with _ioc_db() as conn:
        existing = conn.execute("SELECT * FROM custom_iocs WHERE ioc=? AND ioc_type=?", (ioc, ioc_type)).fetchone()
        if existing:
            prev_cases = []
            try:
                prev_cases = json.loads(existing["corroborating_cases_json"] or "[]")
            except Exception:
                prev_cases = []
            if case_id and case_id not in prev_cases:
                prev_cases.append(case_id)
            corr_count = max(int(existing["corroboration_count"] or 1), len(prev_cases) or 1)
            prev_tier = str(existing["trust_tier"] or "PROVISIONAL").upper()
            # N1: Never let AI downgrade or overwrite an analyst-VERIFIED entry
            if prev_tier == "VERIFIED" and not is_analyst:
                conn.execute(
                    "UPDATE custom_iocs SET corroboration_count=?, corroborating_cases_json=?, updated_at=? WHERE id=?",
                    (corr_count, json.dumps(prev_cases[-20:]), now_iso, existing["id"]),
                )
                row = conn.execute("SELECT * FROM custom_iocs WHERE id=?", (existing["id"],)).fetchone()
                return {"status": "ok", "action": "corroborated_verified", "ioc": ioc[:200], "ioc_type": ioc_type, "verdict": existing["verdict"], "trust_tier": "VERIFIED", "expires_at": existing["expires_at"], "record": _ioc_row_to_dict(row, now_iso)}
            conn.execute(
                """UPDATE custom_iocs
                   SET verdict=?, description=?, source=?, case_id=?, playbook_id=?, rule_name=?,
                       created_by=?, updated_at=?, expires_at=?, trust_tier=?,
                       corroboration_count=?, corroborating_cases_json=?, verified_by=?, verified_at=?
                   WHERE id=?""",
                (verdict, desc, source, case_id, playbook_id, rule_name, created_by, now_iso, expires_at, trust_tier, corr_count, json.dumps(prev_cases[-20:]), verified_by, verified_at, existing["id"]),
            )
            action = "updated"
            row = conn.execute("SELECT * FROM custom_iocs WHERE id=?", (existing["id"],)).fetchone()
        else:
            init_cases = [case_id] if case_id else []
            cur = conn.execute(
                """INSERT INTO custom_iocs
                   (ioc, ioc_type, verdict, description, source, case_id, playbook_id, rule_name, created_by, created_at, updated_at, expires_at, trust_tier, corroboration_count, corroborating_cases_json, verified_by, verified_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ioc, ioc_type, verdict, desc, source, case_id, playbook_id, rule_name, created_by, now_iso, now_iso, expires_at, trust_tier, 1, json.dumps(init_cases), verified_by, verified_at),
            )
            action = "created"
            row = conn.execute("SELECT * FROM custom_iocs WHERE id=?", (cur.lastrowid,)).fetchone()
    return {"status": "ok", "action": action, "ioc": ioc[:200], "ioc_type": ioc_type, "verdict": verdict, "trust_tier": trust_tier, "expires_at": expires_at, "record": _ioc_row_to_dict(row, now_iso)}


@app.get("/health")
async def health():
    siem, phish = await asyncio.gather(_probe(SPLUNK_BASE_URL), _probe(PHISHTOOL_URL))
    with AUDIT_LOCK:
        vt_cached_count = len(VT_CACHE)
    ioc_stats = _ioc_db_stats()
    return {
        "status": "ok",
        "service": "tool-vault-gateway",
        "tools_count": len(READ_ONLY_TOOL_CATALOG),
        "read_auth_configured": bool(TOOL_GATEWAY_READ_TOKEN),
        "write_auth_configured": bool(TOOL_GATEWAY_WRITE_TOKEN),
        "playbook_policy_enforced": ENFORCE_PLAYBOOK_POLICY,
        "max_calls_per_case": MAX_TOOL_CALLS_PER_CASE,
        "vt_cache_entries": vt_cached_count,
        "ioc_stats": ioc_stats,
        "backends": {
            "siem": siem,
            "phishtool": phish,
            "virustotal": {
                "status": "CONNECTED" if VT_API_KEY else "NOT_CONFIGURED",
                "details": f"VT API key vaulted (hidden). Cache entries: {vt_cached_count}." if VT_API_KEY else "Set VT_API_KEY in root .env.",
            },
            "ioc_db": {
                "status": "CONNECTED",
                "details": f"SQLite Custom IOC DB: {ioc_stats['active']} active, {ioc_stats['expired']} expired, {ioc_stats['total_hits']} lookup hit(s).",
            },
            "digital_twin": {
                "status": "CONNECTED",
                "details": (lambda ts: f"SQLite Digital Twin: {ts['assets']} assets, {ts['users']} users, {ts['tickets']} tickets, {ts['active_containments']} active containment(s).")(DIGITAL_TWIN.stats()),
            },
            "cmd_analyzer": {"status": "CONNECTED", "details": "Local deterministic analyzer (no shell execution)."},
        },
    }


@app.get("/policy", dependencies=[Depends(require_read_token)])
def get_policy():
    return {
        "enforced": ENFORCE_PLAYBOOK_POLICY,
        "playbooks": {pb: sorted(tools) for pb, tools in PLAYBOOK_TOOL_POLICY.items()},
    }


@app.get("/tools", dependencies=[Depends(require_read_token)])
def list_tools():
    return {"total": len(READ_ONLY_TOOL_CATALOG), "tools": READ_ONLY_TOOL_CATALOG}


@app.get("/audit", dependencies=[Depends(require_read_token)])
def get_audit(limit: int = 100):
    bounded = max(1, min(500, limit))
    with AUDIT_LOCK:
        return {"total": len(AUDIT_LOG), "audit": list(AUDIT_LOG)[:bounded]}


@app.post("/tools/{tool_name}/invoke", dependencies=[Depends(require_read_token)])
async def invoke_tool(tool_name: str, req: InvokeToolRequest):
    pb_id = (req.playbook_id or "").strip().upper()
    req_agent = (req.agent_name or "").strip()[:200]
    req_model = (req.model_used or "").strip()[:200]
    if tool_name not in ALLOWED_READ_TOOLS:
        _record_audit(req.case_id, tool_name, "read", "denied_policy", 0.0, list(req.arguments.keys()), f"Tool '{tool_name}' not in read-only allowlist", playbook_id=pb_id, agent_name=req_agent, model_used=req_model, arguments=req.arguments)
        raise HTTPException(status_code=403, detail=f"Tool '{tool_name}' is not in the read-only allowlist")

    # Playbook-Based Access Control (PBAC) enforcement
    is_operator_console = req.case_id == "gateway-ui" and pb_id == "OPERATOR"
    if not is_operator_console:
        if ENFORCE_PLAYBOOK_POLICY and not pb_id:
            detail = "Access denied: playbook_id is required by Tool Vault Gateway policy"
            _record_audit(req.case_id, tool_name, "read", "denied_policy", 0.0, list(req.arguments.keys()), detail, playbook_id="", agent_name=req_agent, model_used=req_model, arguments=req.arguments)
            raise HTTPException(status_code=403, detail=detail)
        if pb_id:
            allowed_for_pb = PLAYBOOK_TOOL_POLICY.get(pb_id)
            if allowed_for_pb is None:
                detail = f"Access denied: unknown playbook '{pb_id}'"
                _record_audit(req.case_id, tool_name, "read", "denied_policy", 0.0, list(req.arguments.keys()), detail, playbook_id=pb_id, agent_name=req_agent, model_used=req_model, arguments=req.arguments)
                raise HTTPException(status_code=403, detail=detail)
            if tool_name not in allowed_for_pb:
                detail = f"Access denied: tool '{tool_name}' is not allowed under playbook {pb_id}"
                _record_audit(req.case_id, tool_name, "read", "denied_policy", 0.0, list(req.arguments.keys()), detail, playbook_id=pb_id, agent_name=req_agent, model_used=req_model, arguments=req.arguments)
                raise HTTPException(status_code=403, detail=detail)

    _consume_case_quota(req.case_id)
    call_id = uuid.uuid4().hex[:10]
    t0 = time.perf_counter()
    with AUDIT_LOCK:
        IN_FLIGHT[call_id] = {
            "call_id": call_id,
            "case_id": req.case_id,
            "playbook_id": pb_id,
            "agent_name": req_agent or ("Gateway Operator UI" if is_operator_console else (f"AI Agent ({pb_id})" if pb_id else "Unknown Caller")),
            "model_used": req_model,
            "tool": tool_name,
            "category": _tool_category(tool_name),
            "lane": "read",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "args_keys": list(req.arguments.keys()),
        }
    try:
        if tool_name == "siem.search_events":
            result = await _tool_siem_search(req.arguments)
        elif tool_name == "siem.get_process_tree":
            result = await _tool_process_tree(req.arguments)
        elif tool_name == "siem.get_process_prevalence":
            result = await _tool_process_prevalence(req.arguments)
        elif tool_name == "siem.get_host_timeline":
            result = await _tool_host_timeline(req.arguments)
        elif tool_name == "siem.correlate_user_email":
            result = await _tool_correlate_user_email(req.arguments)
        elif tool_name == "siem.get_scriptblocks":
            result = await _tool_siem_filtered(req.arguments, event_ids="4104,4103", default_hours=24, default_limit=10, require_host=True)
        elif tool_name == "siem.get_network_connections":
            result = await _tool_siem_filtered(req.arguments, event_ids="3,22", default_hours=24, default_limit=15)
        elif tool_name == "siem.get_logons":
            result = await _tool_siem_filtered(req.arguments, event_ids="4624,4625,4648,4672,4768,4769", default_hours=48, default_limit=15)
        elif tool_name == "siem.get_registry_changes":
            result = await _tool_siem_filtered(req.arguments, event_ids="12,13,14", default_hours=24, default_limit=15, require_host=True)
        elif tool_name == "siem.get_file_events":
            result = await _tool_siem_filtered(req.arguments, event_ids="11,15,23,26,PATH", default_hours=24, default_limit=15, require_host=True)
        elif tool_name == "siem.get_persistence_artifacts":
            result = await _tool_siem_filtered(req.arguments, default_keyword="4698,7045,4697,schtasks,cron,preload,insmod,useradd,systemd", default_hours=72, default_limit=15, require_host=True)
        elif tool_name == "siem.get_auditd_bundle":
            result = await _tool_siem_filtered(req.arguments, channel="auditd", default_hours=24, default_limit=20, require_host=True)
        elif tool_name == "edr.get_process_details":
            result = await _tool_edr_process_details(req.arguments)
        elif tool_name == "edr.get_loaded_dlls":
            result = await _tool_siem_filtered(req.arguments, event_ids="7", default_hours=24, default_limit=15, require_host=True)
        elif tool_name == "edr.get_open_sockets":
            result = await _tool_siem_filtered(req.arguments, event_ids="3", default_hours=24, default_limit=15, require_host=True)
        elif tool_name == "idp.get_user_context":
            result = await _tool_idp_user_context(req.arguments)
        elif tool_name == "itsm.lookup_ticket":
            result = {"status": "ok", **DIGITAL_TWIN.lookup_ticket(str(req.arguments.get("ticket_id") or ""))}
        elif tool_name == "cmdb.get_asset_context":
            result = {"status": "ok", **DIGITAL_TWIN.get_asset(str(req.arguments.get("host") or ""))}
        elif tool_name == "mail.search_similar_campaign":
            result = await _tool_mail_campaign(req.arguments)
        elif tool_name == "ti.check_signed_allowlist":
            result = {"status": "ok", **DIGITAL_TWIN.check_signed_allowlist(
                image_path=str(req.arguments.get("image_path") or ""),
                signature=str(req.arguments.get("signature") or ""),
                signed=req.arguments.get("signed"),
                sha256=str(req.arguments.get("sha256") or ""),
            )}
        elif tool_name == "siem.dry_run_tune":
            result = await _tool_dry_run_tune(req.arguments)
        elif tool_name == "siem.analyze_agentic_tempo":
            result = await _tool_agentic_tempo(req.arguments)
        elif tool_name == "cmd.analyze_commandline":
            _cl = str(req.arguments.get("command_line") or "").strip()
            _pn = str(req.arguments.get("process_name") or "").strip()
            _pp = str(req.arguments.get("parent_process") or "").strip()
            if not _cl and not (_pn and _pp):
                result = {
                    "status": "skipped_no_command_line",
                    "risk_score": None,
                    "risk_level": "NOT_APPLICABLE",
                    "indicators": [],
                    "lolbins": [],
                    "mitre_techniques": [],
                }
            else:
                result = analyze_commandline(
                    command_line=_cl,
                    process_name=_pn,
                    parent_process=_pp,
                )
        elif tool_name == "phish.analyze_payload":
            cached = _replay_get(tool_name, req.arguments)
            if cached is not None:
                result = cached
            else:
                result = await _tool_phish_analyze(req.arguments)
                _replay_put(tool_name, req.arguments, result)
        elif tool_name == "vt.lookup_ioc":
            cached = _replay_get(tool_name, req.arguments)
            if cached is not None:
                result = cached
            else:
                result = await _tool_vt_lookup(req.arguments)
                _replay_put(tool_name, req.arguments, result)
        elif tool_name == "ioc.lookup":
            result = _tool_ioc_lookup(req.arguments)
        elif tool_name == "ioc.store":
            src = "analyst" if is_operator_console else "ai_agent"
            result = _tool_ioc_store(req.arguments, default_case_id=req.case_id, default_playbook_id=pb_id, default_source=src)
        else:
            raise HTTPException(status_code=404, detail="Unknown tool")
        elapsed = (time.perf_counter() - t0) * 1000
        status = str(result.get("status", "ok"))
        tool_lane = "intel_write" if tool_name == "ioc.store" else "read"
        _record_audit(
            req.case_id, tool_name, tool_lane, status, elapsed, list(req.arguments.keys()),
            playbook_id=pb_id,
            agent_name=req_agent,
            model_used=req_model,
            arguments=req.arguments,
            result_summary=_summarize_result(tool_name, result),
            result_snapshot=result,
        )
        return {"tool": tool_name, "playbook_id": pb_id, "status": status, "duration_ms": round(elapsed, 1), "result": result}
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError) as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        detail = f"{type(exc).__name__}: {str(exc)[:200]}"
        _record_audit(
            req.case_id, tool_name, "read", "error", elapsed, list(req.arguments.keys()), detail,
            playbook_id=pb_id,
            agent_name=req_agent,
            model_used=req_model,
            arguments=req.arguments,
            result_summary=detail,
            result_snapshot={"status": "error", "error": detail},
        )
        return {"tool": tool_name, "playbook_id": pb_id, "status": "error", "duration_ms": round(elapsed, 1), "result": {"status": "error", "error": detail}}
    finally:
        with AUDIT_LOCK:
            IN_FLIGHT.pop(call_id, None)


@app.post("/writeback/splunk/tune", dependencies=[Depends(require_write_token)])
async def writeback_tune(req: WritebackTuneRequest):
    if not SPLUNK_BASE_URL:
        raise HTTPException(status_code=503, detail="SPLUNK_BASE_URL is not configured in gateway")
    t0 = time.perf_counter()
    path = f"/api/rules/{quote(req.rule_name, safe='')}/tune"
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.post(
                f"{SPLUNK_BASE_URL}{path}",
                headers=_splunk_headers(),
                json={
                    "decision": req.decision,
                    "case_id": req.case_id,
                    "reviewer": req.reviewer,
                    "analyst_notes": req.analyst_notes,
                    "proposed_condition": req.proposed_condition,
                },
            )
            resp.raise_for_status()
            data = resp.json()
        _record_audit(
            req.case_id, "writeback.splunk.tune", "write", "ok", (time.perf_counter() - t0) * 1000,
            ["rule_name", "decision", "reviewer"],
            arguments={"rule_name": req.rule_name, "decision": req.decision, "reviewer": req.reviewer, "proposed_condition": req.proposed_condition},
            result_summary=f"{req.rule_name} -> {data.get('status', 'ok')}",
            result_snapshot=data,
        )
        return data
    except (httpx.HTTPError, ValueError) as exc:
        detail = f"{type(exc).__name__}: {str(exc)[:200]}"
        _record_audit(req.case_id, "writeback.splunk.tune", "write", "error", (time.perf_counter() - t0) * 1000, ["rule_name"], detail)
        raise HTTPException(status_code=502, detail=f"Splunk write-back failed: {detail}") from exc


@app.post("/writeback/splunk/close-alert", dependencies=[Depends(require_write_token)])
async def writeback_close_alert(req: WritebackCloseAlertRequest):
    if not SPLUNK_BASE_URL:
        raise HTTPException(status_code=503, detail="SPLUNK_BASE_URL is not configured in gateway")
    t0 = time.perf_counter()
    path = f"/api/alerts/{quote(req.alert_id, safe='')}/close"
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.post(
                f"{SPLUNK_BASE_URL}{path}",
                headers=_splunk_headers(),
                json={
                    "decision": req.decision,
                    "status": req.status,
                    "case_id": req.case_id,
                    "reviewer": req.reviewer,
                    "analyst_notes": req.analyst_notes,
                    "verdict": req.verdict,
                    "response_action": req.response_action,
                },
            )
            resp.raise_for_status()
            data = resp.json()
        _record_audit(
            req.case_id, "writeback.splunk.close_alert", "write", "ok", (time.perf_counter() - t0) * 1000,
            ["alert_id", "status", "reviewer"],
            arguments={"alert_id": req.alert_id, "status": req.status, "reviewer": req.reviewer},
            result_summary=f"{req.alert_id[:8]}… -> {data.get('status', req.status)}",
            result_snapshot=data,
        )
        return data
    except (httpx.HTTPError, ValueError) as exc:
        detail = f"{type(exc).__name__}: {str(exc)[:200]}"
        _record_audit(req.case_id, "writeback.splunk.close_alert", "write", "error", (time.perf_counter() - t0) * 1000, ["alert_id"], detail)
        raise HTTPException(status_code=502, detail=f"Splunk alert close failed: {detail}") from exc


@app.post("/writeback/splunk/sync-open-alerts", dependencies=[Depends(require_read_token)])
async def sync_open_alerts(include_forwarded: bool = True):
    if not SPLUNK_BASE_URL:
        return {"status": "not_configured", "forwarded_count": 0, "failed_count": 0}
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.post(
                f"{SPLUNK_BASE_URL}/api/forward-open-alerts",
                params={"include_forwarded": "true" if include_forwarded else "false"},
                headers=_splunk_headers(),
            )
            resp.raise_for_status()
            return resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"SIEM sync failed: {type(exc).__name__}") from exc


@app.get("/api/phish/stats", dependencies=[Depends(require_read_token)])
async def phish_stats_proxy():
    if not PHISHTOOL_URL:
        return {"status": "not_configured"}
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.get(f"{PHISHTOOL_URL}/queue/stats", headers=_phishtool_headers())
            resp.raise_for_status()
            return resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"PhishTool stats unavailable: {type(exc).__name__}") from exc


@app.get("/api/phish/history", dependencies=[Depends(require_read_token)])
async def phish_history_proxy(limit: int = 50):
    if not PHISHTOOL_URL:
        return {"status": "not_configured", "jobs": []}
    bounded = max(1, min(100, limit))
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.get(f"{PHISHTOOL_URL}/queue/history", params={"limit": str(bounded)}, headers=_phishtool_headers())
            resp.raise_for_status()
            return resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"PhishTool history unavailable: {type(exc).__name__}") from exc


@app.get("/api/phish/result/{job_id}", dependencies=[Depends(require_read_token)])
async def phish_result_proxy(job_id: str):
    if not PHISHTOOL_URL:
        raise HTTPException(status_code=503, detail="PHISHTOOL_URL is not configured")
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.get(f"{PHISHTOOL_URL}/queue/result/{quote(job_id, safe='')}", headers=_phishtool_headers())
            resp.raise_for_status()
            return resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"PhishTool result unavailable: {type(exc).__name__}") from exc


@app.post("/api/phish/submit", dependencies=[Depends(require_read_token)])
async def phish_submit_proxy(payload: dict[str, Any]):
    if not PHISHTOOL_URL:
        raise HTTPException(status_code=503, detail="PHISHTOOL_URL is not configured")
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.post(f"{PHISHTOOL_URL}/queue/submit", json=payload, headers=_phishtool_headers())
            resp.raise_for_status()
            data = resp.json()
        _record_audit(
            "gateway-ui", "phish.submit", "read", "queued", (time.perf_counter() - t0) * 1000,
            list(payload.keys()),
            result_summary=f"queued job {data.get('job_id', '')}",
            result_snapshot=data,
        )
        return data
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"PhishTool submit failed: {type(exc).__name__}") from exc


@app.get("/api/iocs", dependencies=[Depends(require_read_token)])
def api_list_iocs(
    q: str = "",
    ioc_type: str = "",
    verdict: str = "",
    source: str = "",
    include_expired: bool = False,
    limit: int = 200,
):
    now_iso = datetime.now(timezone.utc).isoformat()
    bounded = max(1, min(500, limit))
    clauses = []
    params: list[Any] = []
    if not include_expired:
        clauses.append("expires_at > ?")
        params.append(now_iso)
    if ioc_type:
        clauses.append("ioc_type = ?")
        params.append(ioc_type.strip().lower())
    if verdict:
        clauses.append("verdict = ?")
        params.append(verdict.strip().upper())
    if source:
        clauses.append("source = ?")
        params.append(source.strip().lower())
    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(ioc LIKE ? OR description LIKE ? OR case_id LIKE ? OR rule_name LIKE ?)")
        params.extend([like, like, like, like])
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with _ioc_db() as conn:
        rows = conn.execute(f"SELECT * FROM custom_iocs {where} ORDER BY updated_at DESC LIMIT ?", (*params, bounded)).fetchall()
    return {
        "stats": _ioc_db_stats(),
        "total": len(rows),
        "iocs": [_ioc_row_to_dict(r, now_iso) for r in rows],
    }


@app.post("/api/iocs", dependencies=[Depends(require_read_token)])
def api_create_ioc(payload: dict[str, Any]):
    t0 = time.perf_counter()
    res = _tool_ioc_store(payload, default_case_id=str(payload.get("case_id") or "gateway-ui"), default_playbook_id="OPERATOR", default_source="analyst")
    _record_audit(
        str(payload.get("case_id") or "gateway-ui"), "ioc.store", "intel_write", str(res.get("status", "ok")),
        (time.perf_counter() - t0) * 1000, list(payload.keys()),
        playbook_id="OPERATOR", arguments=payload,
        result_summary=_summarize_result("ioc.store", res), result_snapshot=res,
    )
    if res.get("status") != "ok":
        raise HTTPException(status_code=422, detail=res.get("error") or res.get("detail") or "Could not store IOC")
    return res


@app.post("/api/iocs/{ioc_id}/verify", dependencies=[Depends(require_read_token)])
def api_verify_ioc(ioc_id: int, payload: dict[str, Any] | None = None):
    reviewer = str((payload or {}).get("reviewer") or "SOC Analyst")[:200]
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    with _ioc_db() as conn:
        row = conn.execute("SELECT * FROM custom_iocs WHERE id=?", (ioc_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="IOC not found")
        cur_exp = str(row["expires_at"] or "")
        ext_days = 90 if str(row["verdict"]).upper() == "MALICIOUS" else 30
        new_exp = max(cur_exp, (now + timedelta(days=ext_days)).isoformat())
        conn.execute(
            "UPDATE custom_iocs SET trust_tier='VERIFIED', verified_by=?, verified_at=?, updated_at=?, expires_at=? WHERE id=?",
            (reviewer, now_iso, now_iso, new_exp, ioc_id),
        )
        updated = conn.execute("SELECT * FROM custom_iocs WHERE id=?", (ioc_id,)).fetchone()
    _record_audit("gateway-ui", "ioc.verify", "intel_write", "ok", 0.0, ["id"], playbook_id="OPERATOR", result_summary=f"promoted {row['ioc_type']}: {row['ioc']} -> VERIFIED")
    return {"status": "verified", "record": _ioc_row_to_dict(updated, now_iso)}


@app.delete("/api/iocs/{ioc_id}", dependencies=[Depends(require_read_token)])
def api_delete_ioc(ioc_id: int):
    with _ioc_db() as conn:
        row = conn.execute("SELECT ioc, ioc_type FROM custom_iocs WHERE id=?", (ioc_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="IOC not found")
        conn.execute("DELETE FROM custom_iocs WHERE id=?", (ioc_id,))
    _record_audit("gateway-ui", "ioc.delete", "intel_write", "ok", 0.0, ["id"], playbook_id="OPERATOR", result_summary=f"deleted {row['ioc_type']}: {row['ioc']}")
    return {"status": "deleted", "id": ioc_id, "ioc": row["ioc"]}


class ContainmentRequest(BaseModel):
    target_type: Literal["host", "user"]
    target_val: str = Field(min_length=1, max_length=255)
    action: Literal["ISOLATED", "DISABLED"] = "ISOLATED"
    reason: str = Field(default="Contained via VaultSOC write-lane", max_length=500)
    case_id: str = Field(default="", max_length=120)
    actor: str = Field(default="SOC Analyst", max_length=120)


@app.get("/api/twin/stats", dependencies=[Depends(require_read_token)])
def api_twin_stats():
    return {"status": "ok", "stats": DIGITAL_TWIN.stats(), "containment": DIGITAL_TWIN.list_containment()}


@app.get("/api/containment", dependencies=[Depends(require_read_token)])
def api_list_containment():
    return {"containment": DIGITAL_TWIN.list_containment()}


@app.post("/writeback/contain", dependencies=[Depends(require_write_token)])
def api_contain_target(payload: ContainmentRequest):
    rec = DIGITAL_TWIN.set_containment(
        target_type=payload.target_type, target_val=payload.target_val,
        action=payload.action, reason=payload.reason,
        case_id=payload.case_id, actor=payload.actor,
    )
    _record_audit(payload.case_id or "gateway-ui", f"edr.contain_{payload.target_type}", "write", "ok", 0.0, ["target_type", "target_val", "action"], playbook_id="HITL", result_summary=f"{payload.action} {payload.target_type}: {payload.target_val}")
    return {"status": "ok", "record": rec}


@app.post("/writeback/release", dependencies=[Depends(require_write_token)])
def api_release_target(payload: ContainmentRequest):
    rec = DIGITAL_TWIN.release_containment(target_type=payload.target_type, target_val=payload.target_val, actor=payload.actor)
    if not rec:
        raise HTTPException(status_code=404, detail="Containment record not found")
    _record_audit(payload.case_id or "gateway-ui", f"edr.release_{payload.target_type}", "write", "ok", 0.0, ["target_type", "target_val"], playbook_id="HITL", result_summary=f"RELEASED {payload.target_type}: {payload.target_val}")
    return {"status": "ok", "record": rec}


@app.get("/api/overview", dependencies=[Depends(require_read_token)])
async def gateway_overview():
    h = await health()
    phish_stats: dict[str, Any] = {}
    if PHISHTOOL_URL:
        try:
            async with httpx.AsyncClient(timeout=2.5, follow_redirects=False, trust_env=False) as client:
                r = await client.get(f"{PHISHTOOL_URL}/queue/stats", headers=_phishtool_headers())
                if r.status_code == 200:
                    phish_stats = r.json()
        except Exception:
            phish_stats = {}

    with AUDIT_LOCK:
        logs = list(AUDIT_LOG)
        in_flight = list(IN_FLIGHT.values())

    by_tool: dict[str, dict[str, Any]] = {}
    read_ct = write_ct = err_ct = 0
    for entry in logs:
        if entry["lane"] == "read":
            read_ct += 1
        else:
            write_ct += 1
        if entry["status"] in {"error", "timeout"}:
            err_ct += 1
        t = entry["tool"]
        b = by_tool.setdefault(t, {"calls": 0, "errors": 0, "total_ms": 0.0})
        b["calls"] += 1
        if entry["status"] in {"error", "timeout"}:
            b["errors"] += 1
        b["total_ms"] += float(entry.get("duration_ms") or 0.0)

    tools_enriched = []
    for item in READ_ONLY_TOOL_CATALOG:
        st = by_tool.get(item["name"], {"calls": 0, "errors": 0, "total_ms": 0.0})
        backend_info = (h.get("backends") or {}).get(item.get("backend", ""), {"status": "CONNECTED"})
        tools_enriched.append(
            {
                **item,
                "backend_status": backend_info.get("status", "UNKNOWN"),
                "allowed_playbooks": sorted(pb for pb, tools in PLAYBOOK_TOOL_POLICY.items() if item["name"] in tools),
                "stats": {
                    "calls": st["calls"],
                    "errors": st["errors"],
                    "avg_ms": round(st["total_ms"] / st["calls"], 1) if st["calls"] else None,
                },
            }
        )

    return {
        "health": h,
        "tools": tools_enriched,
        "in_flight": in_flight,
        "audit_summary": {
            "total": len(logs),
            "read_count": read_ct,
            "write_count": write_ct,
            "error_count": err_ct,
        },
        "phish_stats": phish_stats,
    }


@app.get("/", response_class=HTMLResponse)
def gateway_console():
    return r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#121212"><title>Tool Vault Gateway | SOC Console</title><style>
:root{color-scheme:dark;--rail:#0a0a0a;--bg:#121212;--surface:#1b1b1b;--soft:#161616;--hover:#262626;--line:#2c2c2c;--line-2:#3d3d3d;--text:#efefef;--text-2:#c4c4c4;--muted:#929292;--faint:#6c6c6c;--red:#d71920;--blue:#2c6de6;--link:#5c9ce6;--green:#22c55e;--amber:#f59e0b;--radius:3px}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:13px/1.45 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding-left:48px;min-width:320px}button,input,select,textarea{font:inherit;color:inherit}a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
.rail{position:fixed;left:0;top:0;bottom:0;width:48px;background:var(--rail);border-right:1px solid var(--line);display:flex;flex-direction:column;align-items:center;z-index:20}.rail-logo{width:48px;height:48px;display:grid;place-items:center;border-bottom:1px solid var(--line);cursor:pointer}.brand-dot{width:22px;height:22px;border-radius:50%;background:var(--red);display:grid;place-items:center;position:relative}.brand-dot::after{content:"";width:10px;height:10px;border:2px solid #fff;border-left-color:transparent;border-bottom-color:transparent;border-radius:50%;transform:rotate(45deg)}
.rail-btn{width:48px;height:42px;display:grid;place-items:center;background:transparent;border:0;border-left:2px solid transparent;color:var(--muted);cursor:pointer}.rail-btn:hover{background:#1a1a1a;color:var(--text)}.rail-btn.active{background:#242424;color:var(--text);border-left-color:var(--red)}.rail-btn svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.topbar{height:48px;position:sticky;top:0;z-index:15;background:var(--surface);border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 18px;gap:12px}.brand{display:flex;align-items:center;gap:10px}.brand-title{font-size:16px;font-weight:500}.brand-sub{color:var(--muted);font-size:13px;padding-left:10px;border-left:1px solid var(--line-2)}.top-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.tabbar{height:40px;position:sticky;top:48px;z-index:12;background:var(--surface);border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 18px;gap:10px;overflow-x:auto}.tabs{display:flex;gap:4px;height:100%}.tab-btn{height:100%;background:transparent;border:0;border-bottom:2px solid transparent;color:var(--muted);padding:0 13px;font-size:13px;font-weight:500;cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap}.tab-btn:hover{color:var(--text)}.tab-btn.active{color:var(--text);border-bottom-color:var(--red)}
.pill{font-size:10.5px;font-weight:600;padding:1px 6px;border-radius:999px;background:#262626;color:var(--text-2)}.pill.blue{background:#15253d;color:#93c5fd;border:1px solid #284c82}.pill.zero{display:none}
.chip{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border:1px solid var(--line-2);border-radius:2px;font-size:10.5px;font-weight:600;background:#161616;color:var(--muted);white-space:nowrap}.chip.ok{border-color:#245436;background:#132b1c;color:#86efac}.chip.blue{border-color:#284c82;background:#15253d;color:#93c5fd}.chip.amber{border-color:#5c4616;background:#2e240e;color:#fcd34d}.chip.red{border-color:#632428;background:#331618;color:#fca5a5}
.dot{width:7px;height:7px;border-radius:50%;background:currentColor}.dot.pulse{animation:pulse 1.2s ease-in-out infinite}@keyframes pulse{0%,100%{opacity:1}50%{opacity:.25}}
main{max-width:1620px;margin:0 auto;padding:16px 20px 44px}.hidden{display:none!important}
.kpi-strip{display:flex;gap:24px;flex-wrap:wrap;padding-bottom:14px;margin-bottom:14px;border-bottom:1px solid var(--line)}.kpi{display:flex;align-items:baseline;gap:8px}.kpi span{color:var(--muted);font-size:12px}.kpi strong{font-size:18px;font-weight:600;font-variant-numeric:tabular-nums}.kpi.blue strong{color:var(--link)}.kpi.green strong{color:var(--green)}.kpi.amber strong{color:var(--amber)}.kpi.red strong{color:#ff8a8a}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);margin-bottom:14px;overflow:hidden}.panel-head{padding:11px 16px;border-bottom:1px solid var(--line);background:#171717;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}.panel-head h2{margin:0;font-size:13.5px;font-weight:600}.panel-head p{margin:2px 0 0;color:var(--muted);font-size:11.5px}.panel-body{padding:14px 16px}
.btn{height:30px;padding:0 12px;border:1px solid var(--line-2);border-radius:var(--radius);background:#1f1f1f;color:var(--text);font-size:12px;font-weight:500;cursor:pointer;display:inline-flex;align-items:center;gap:6px}.btn:hover:not(:disabled){background:#2c2c2c}.btn-primary{background:var(--blue);border-color:var(--blue);color:#fff}.btn-primary:hover:not(:disabled){background:#3b7cf0}.btn-sm{height:26px;padding:0 9px;font-size:11px}.btn:disabled{opacity:.5;cursor:wait}
.ctrl{background:var(--soft);border:1px solid var(--line-2);border-radius:var(--radius);color:var(--text);font-size:12px;padding:6px 9px;outline:none}.ctrl:focus{border-color:var(--link)}input.ctrl,select.ctrl{height:30px}textarea.ctrl{width:100%;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical}
.filter-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}.table-wrap{overflow:auto}.data-table{width:100%;border-collapse:collapse;white-space:nowrap}.data-table th{padding:9px 12px;border-bottom:1px solid var(--line);background:#161616;color:var(--muted);font-size:11.5px;font-weight:500;text-align:left}.data-table td{padding:9px 12px;border-bottom:1px solid #242424;color:var(--text-2);font-size:12px;vertical-align:top}.data-table tbody tr:hover{background:var(--hover)}.data-table tbody tr:last-child td{border-bottom:0}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}.wrap-cell{white-space:normal;max-width:340px;word-break:break-word}.empty{text-align:center;padding:28px!important;color:var(--muted)!important}
pre{margin:6px 0;padding:10px;background:#0e0e0e;border:1px solid var(--line);border-radius:var(--radius);font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#d0d0d0;white-space:pre-wrap;word-break:break-word;max-height:300px;overflow:auto}
.grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.tool-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;padding:14px}.tool-card{background:var(--soft);border:1px solid var(--line);border-left:3px solid var(--blue);border-radius:var(--radius);padding:13px 14px}.tool-card h3{margin:0;font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}.muted{color:var(--muted);font-size:11.5px}label.fld{display:block;color:var(--muted);font-size:11.5px;margin-bottom:8px}label.fld>input,label.fld>select,label.fld>textarea{width:100%;margin-top:4px}
@media(max-width:960px){.grid-2,.tool-grid{grid-template-columns:1fr}}@media(max-width:620px){body{padding-left:0}.rail{display:none}}
</style></head><body>
<aside class="rail" aria-label="Gateway navigation">
  <div class="rail-logo" onclick="switchTab('overview')" title="Tool Vault Gateway"><div class="brand-dot"></div></div>
  <button class="rail-btn active" data-rail="overview" title="Overview &amp; AI Requests" onclick="switchTab('overview')"><svg viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></button>
  <button class="rail-btn" data-rail="registry" title="Tool Registry" onclick="switchTab('registry')"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg></button>
  <button class="rail-btn" data-rail="siem" title="SIEM Query Tool" onclick="switchTab('siem')"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></button>
  <button class="rail-btn" data-rail="phish" title="PhishTool" onclick="switchTab('phish')"><svg viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg></button>
  <button class="rail-btn" data-rail="cmd" title="CMD Analyzer" onclick="switchTab('cmd')"><svg viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg></button>
  <button class="rail-btn" data-rail="vt" title="VirusTotal" onclick="switchTab('vt')"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="3"/></svg></button>
  <button class="rail-btn" data-rail="ioc" title="Custom IOC Database" onclick="switchTab('ioc')"><svg viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg></button>
  <button class="rail-btn" data-rail="twin" title="Digital Twin (EDR/CMDB/IdP/ITSM)" onclick="switchTab('twin')"><svg viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/></svg></button>
</aside>

<header class="topbar">
  <div class="brand"><span class="brand-title">Tool Vault Gateway</span><span class="brand-sub" id="breadcrumb">Overview &amp; AI Requests</span></div>
  <div class="top-right">
    <span id="liveChip" class="chip ok"><i class="dot pulse"></i><span>Live 3s</span></span>
    <span id="siemChip" class="chip">SIEM —</span>
    <span id="phishChip" class="chip">PhishTool —</span>
    <span id="vtChip" class="chip">VT —</span>
    <span id="pbacChip" class="chip blue">PBAC —</span>
    <input id="readToken" class="ctrl" type="password" style="width:165px;height:28px;font-size:11px;" placeholder="Read token (optional)" />
    <a class="btn btn-sm" href="/docs">API docs</a>
  </div>
</header>

<div class="tabbar">
  <div class="tabs">
    <button class="tab-btn active" data-tab="overview" onclick="switchTab('overview')">Overview &amp; AI Requests <span id="inFlightPill" class="pill blue zero">0</span></button>
    <button class="tab-btn" data-tab="registry" onclick="switchTab('registry')">Tool Registry <span id="toolCountPill" class="pill">0</span></button>
    <button class="tab-btn" data-tab="siem" onclick="switchTab('siem')">SIEM Query Tool</button>
    <button class="tab-btn" data-tab="phish" onclick="switchTab('phish')">PhishTool <span id="phishQueuePill" class="pill zero">0</span></button>
    <button class="tab-btn" data-tab="cmd" onclick="switchTab('cmd')">CMD Analyzer</button>
    <button class="tab-btn" data-tab="vt" onclick="switchTab('vt')">VirusTotal</button>
    <button class="tab-btn" data-tab="ioc" onclick="switchTab('ioc')">Custom IOCs <span id="iocCountPill" class="pill zero">0</span></button>
    <button class="tab-btn" data-tab="twin" onclick="switchTab('twin')">Digital Twin <span id="twinCountPill" class="pill blue">8</span></button>
  </div>
  <button class="btn btn-sm" onclick="refreshAll()">Refresh</button>
</div>

<main>
  <div class="kpi-strip">
    <div class="kpi blue"><span>Registered tools</span><strong id="kTools">—</strong></div>
    <div class="kpi blue"><span>In-flight</span><strong id="kFlight">0</strong></div>
    <div class="kpi"><span>Total AI calls</span><strong id="kTotal">0</strong></div>
    <div class="kpi green"><span>Read calls</span><strong id="kRead">0</strong></div>
    <div class="kpi amber"><span>Write-back calls</span><strong id="kWrite">0</strong></div>
    <div class="kpi red"><span>Errors</span><strong id="kErr">0</strong></div>
    <div class="kpi"><span>PhishTool queued</span><strong id="kPhishQ">0</strong></div>
  </div>
  <div id="errBanner" class="muted" style="color:#fca5a5;margin-bottom:8px;"></div>

  <!-- TAB 1: OVERVIEW & AI REQUESTS -->
  <div id="tab-overview">
    <section class="panel">
      <div class="panel-head"><div><h2>Live in-flight queue</h2><p>Active tool calls currently executing on behalf of the AI triage agent.</p></div></div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Call ID</th><th>Case ID</th><th>Agent / Model</th><th>Tool</th><th>Category</th><th>Lane</th><th>Started</th></tr></thead><tbody id="inFlightBody"><tr><td class="empty" colspan="7">No active in-flight calls.</td></tr></tbody></table></div>
    </section>

    <section class="panel">
      <div class="panel-head"><div><h2>All AI request &amp; write-back history</h2><p>Unified audit log showing which AI agent &amp; model called each tool across SIEM, Digital Twin (EDR/CMDB/IdP/ITSM), CMD, PhishTool, VT, IOCs, and write-backs.</p></div><a class="btn btn-sm" href="/audit">JSON API</a></div>
      <div class="panel-body" style="padding-bottom:8px;">
        <div class="filter-bar">
          <select id="fLane" class="ctrl" onchange="renderAudit()"><option value="all">Lane: All</option><option value="read">Lane: Read</option><option value="intel_write">Lane: Intel Write</option><option value="write">Lane: Write</option></select>
          <select id="fCat" class="ctrl" onchange="renderAudit()"><option value="all">Category: All</option><option value="SIEM">SIEM</option><option value="EDR (Twin)">EDR (Twin)</option><option value="CMDB (Twin)">CMDB (Twin)</option><option value="Identity (Twin)">Identity (Twin)</option><option value="ITSM (Twin)">ITSM (Twin)</option><option value="Email (Twin)">Email (Twin)</option><option value="CMD Analyzer">CMD Analyzer</option><option value="PhishTool">PhishTool</option><option value="Threat Intel">Threat Intel (VT / Allowlist)</option><option value="Custom IOC">Custom IOC DB</option></select>
          <select id="fStatus" class="ctrl" onchange="renderAudit()"><option value="all">Status: All</option><option value="ok">OK</option><option value="denied_policy">DENIED (PBAC)</option><option value="error">Error / Timeout</option></select>
          <input id="fSearch" class="ctrl" type="search" style="min-width:240px;" placeholder="Search case ID, agent, model, tool, summary…" oninput="renderAudit()" />
        </div>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Case ID</th><th>Agent / Model</th><th>Playbook</th><th>Tool</th><th>Lane</th><th>Status</th><th>Duration</th><th>Summary</th><th>Payload</th></tr></thead><tbody id="auditBody"><tr><td class="empty" colspan="10">No requests recorded yet.</td></tr></tbody></table></div>
    </section>
  </div>

  <!-- TAB 2: TOOL REGISTRY (auto-populated from /api/overview) -->
  <div id="tab-registry" class="hidden">
    <section class="panel">
      <div class="panel-head"><div><h2>Registered read-only tools</h2><p>Dynamically loaded from the gateway catalog—any new or updated tool appears here automatically. Write-back tools are isolated on the gated write lane.</p></div><a class="btn btn-sm" href="/tools">JSON API</a></div>
      <div id="toolGrid" class="tool-grid"><div class="muted">Loading tools…</div></div>
    </section>
  </div>

  <!-- TAB 3: SIEM QUERY TOOL -->
  <div id="tab-siem" class="hidden">
    <section class="panel" style="margin-bottom:14px;">
      <div class="panel-head"><div><h2>Run SIEM query tool</h2><p>Executes parameterized, read-only SIEM queries through the gateway (audited).</p></div></div>
      <div class="panel-body">
        <div class="grid-2" style="gap:12px;align-items:start;">
          <div>
            <label class="fld">Tool
              <select id="siemToolSel" class="ctrl" onchange="updateSiemPlaceholder()">
                <option value="siem.search_events">siem.search_events</option>
                <option value="siem.get_process_tree">siem.get_process_tree</option>
                <option value="siem.get_process_prevalence">siem.get_process_prevalence</option>
                <option value="siem.get_host_timeline">siem.get_host_timeline</option>
                <option value="siem.correlate_user_email">siem.correlate_user_email</option>
                <option value="siem.get_scriptblocks">siem.get_scriptblocks</option>
                <option value="siem.get_network_connections">siem.get_network_connections</option>
                <option value="siem.get_logons">siem.get_logons</option>
                <option value="siem.get_registry_changes">siem.get_registry_changes</option>
                <option value="siem.get_file_events">siem.get_file_events</option>
                <option value="siem.get_persistence_artifacts">siem.get_persistence_artifacts</option>
                <option value="siem.get_auditd_bundle">siem.get_auditd_bundle</option>
                <option value="siem.dry_run_tune">siem.dry_run_tune</option>
                <option value="siem.analyze_agentic_tempo">siem.analyze_agentic_tempo</option>
              </select>
            </label>
            <button class="btn btn-primary" onclick="runSiemTool()">Run query</button>
          </div>
          <label class="fld" style="margin:0;">Arguments (JSON)<textarea id="siemArgs" class="ctrl" rows="4"></textarea></label>
        </div>
        <pre id="siemOut" class="hidden" style="margin-top:10px;max-height:280px;overflow:auto;"></pre>
      </div>
    </section>

    <section class="panel" style="margin-bottom:14px;">
      <div class="panel-head">
        <div><h2>SIEM query &amp; write-back activity</h2><p>All AI agent and operator SIEM calls. Click <strong>Inspect</strong> to open full JSON in a pinned viewer that never auto-minimizes on refresh.</p></div>
        <span id="siemActCount" class="chip blue">0 calls</span>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Case</th><th>Tool</th><th>Status</th><th>Duration</th><th>Summary</th><th>Details</th></tr></thead><tbody id="siemAuditBody"><tr><td class="empty" colspan="7">No SIEM calls yet.</td></tr></tbody></table></div>
    </section>
  </div>

  <!-- TAB 4: PHISHTOOL -->
  <div id="tab-phish" class="hidden">
    <div class="grid-2">
      <section class="panel">
        <div class="panel-head"><div><h2>Submit to PhishTool queue</h2><p>Upload a <code>.eml</code> file or paste JSON email data. Routed through the gateway using vaulted credentials.</p></div><span id="phishWorkerChip" class="chip">Worker —</span></div>
        <div class="panel-body">
          <div class="kpi-strip" style="margin-bottom:12px;">
            <div class="kpi"><span>Queued</span><strong id="pQueued">0</strong></div>
            <div class="kpi blue"><span>Processing</span><strong id="pProc">0</strong></div>
            <div class="kpi green"><span>Completed</span><strong id="pComp">0</strong></div>
            <div class="kpi red"><span>Failed</span><strong id="pFail">0</strong></div>
          </div>
          <label class="fld">Upload .eml file<input id="emlFile" class="ctrl" type="file" accept=".eml" style="padding-top:4px;" /></label>
          <label class="fld">Or email JSON payload<textarea id="phishJson" class="ctrl" rows="4">{"from":"invoice@sender.invalid","subject":"Invoice check","body_text":"Please review https://sender.invalid/login"}</textarea></label>
          <div style="display:flex;gap:8px;align-items:center;">
            <button class="btn btn-primary" onclick="submitPhish()">Submit to queue</button>
            <span id="phishFeedback" class="muted"></span>
          </div>
        </div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>PhishTool queue &amp; history</h2><p>Click any job to inspect its full deterministic report.</p></div><button class="btn btn-sm" onclick="loadPhish()">Refresh</button></div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Job ID</th><th>Type</th><th>Status</th><th>Risk</th><th>Submitted</th></tr></thead><tbody id="phishBody"><tr><td class="empty" colspan="5">Loading…</td></tr></tbody></table></div>
      </section>
    </div>
    <section class="panel hidden" id="phishReportPanel">
      <div class="panel-head"><div><h2 id="phishReportTitle">PhishTool Report</h2></div><button class="btn btn-sm" onclick="document.getElementById('phishReportPanel').classList.add('hidden')">Close</button></div>
      <div class="panel-body"><pre id="phishReportPre"></pre></div>
    </section>
  </div>

  <!-- TAB 5: CMD ANALYZER -->
  <div id="tab-cmd" class="hidden">
    <div class="grid-2">
      <section class="panel">
        <div class="panel-head"><div><h2>Test command-line analyzer</h2><p>Deterministic Base64 decoding, LOLBin detection, and IOC extraction (never executes commands).</p></div></div>
        <div class="panel-body">
          <label class="fld">Parent process<input id="cmdParent" class="ctrl" value="winword.exe" /></label>
          <label class="fld">Process name<input id="cmdProc" class="ctrl" value="powershell.exe" /></label>
          <label class="fld">Command line<textarea id="cmdLine" class="ctrl" rows="3">powershell.exe -NoP -W Hidden -Enc SQBFAFgA</textarea></label>
          <button class="btn btn-primary" onclick="runCmdTool()">Analyze</button>
          <pre id="cmdOut" class="hidden"></pre>
        </div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Recent CMD analyzer calls</h2><p>All command-line analyses invoked by the AI agent or operators.</p></div></div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Case</th><th>Status</th><th>Duration</th><th>Summary</th><th>Details</th></tr></thead><tbody id="cmdAuditBody"><tr><td class="empty" colspan="6">No CMD analyzer calls yet.</td></tr></tbody></table></div>
      </section>
    </div>
  </div>
  <!-- TAB 6: VIRUSTOTAL -->
  <div id="tab-vt" class="hidden">
    <div class="grid-2">
      <section class="panel">
        <div class="panel-head"><div><h2>VirusTotal IOC Lookup</h2><p>Query IP, domain, URL, or MD5/SHA1/SHA256 hash. API key is vaulted in the gateway; results are cached 1h; private/<code>.invalid</code> IOCs are skipped.</p></div><span id="vtKeyChip" class="chip">Key —</span></div>
        <div class="panel-body">
          <div class="kpi-strip" style="margin-bottom:12px;">
            <div class="kpi blue"><span>VT calls</span><strong id="vtCalls">0</strong></div>
            <div class="kpi"><span>Cached entries</span><strong id="vtCached">0</strong></div>
            <div class="kpi red"><span>Malicious hits</span><strong id="vtMal">0</strong></div>
          </div>
          <label class="fld">IOC (IP, domain, URL, or file hash)<input id="vtIoc" class="ctrl" placeholder="e.g. 8.8.8.8, example.org, or SHA256 hash" /></label>
          <label class="fld">Type
            <select id="vtType" class="ctrl">
              <option value="auto" selected>Auto-detect</option>
              <option value="ip">IP address</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="hash">File hash (MD5/SHA1/SHA256)</option>
            </select>
          </label>
          <button class="btn btn-primary" onclick="runVtTool()">Lookup in VirusTotal</button>
          <pre id="vtOut" class="hidden"></pre>
        </div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>VirusTotal lookup history</h2><p>All AI agent and operator VirusTotal requests.</p></div></div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Case</th><th>Playbook</th><th>Status</th><th>Duration</th><th>Summary</th><th>Details</th></tr></thead><tbody id="vtAuditBody"><tr><td class="empty" colspan="7">No VirusTotal lookups yet.</td></tr></tbody></table></div>
      </section>
    </div>
  </div>
  <!-- TAB 7: CUSTOM IOC DATABASE -->
  <div id="tab-ioc" class="hidden">
    <div class="kpi-strip" style="margin-bottom:14px;">
      <div class="kpi blue"><span>Active IOCs</span><strong id="iocActive">0</strong></div>
      <div class="kpi"><span>AI-Added</span><strong id="iocAi">0</strong></div>
      <div class="kpi"><span>Analyst-Added</span><strong id="iocAnalyst">0</strong></div>
      <div class="kpi ok"><span>Lookup Hits</span><strong id="iocHits">0</strong></div>
      <div class="kpi"><span>Expired</span><strong id="iocExpired">0</strong></div>
    </div>
    <div class="grid-2" style="margin-bottom:14px;">
      <section class="panel">
        <div class="panel-head"><div><h2>Add / Upload Custom IOC</h2><p>Store an IP, domain, URL, email address, or file hash with description and expiry date. Shared with AI playbooks via <code>ioc.lookup</code>.</p></div></div>
        <div class="panel-body">
          <div class="grid-2" style="gap:8px;">
            <label class="fld">IOC value<input id="iocVal" class="ctrl" placeholder="e.g. bad.invalid, a@b.invalid, SHA256, IP" /></label>
            <label class="fld">Type
              <select id="iocTypeSel" class="ctrl">
                <option value="auto" selected>Auto-detect</option>
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="email">Email</option>
                <option value="hash">Hash (MD5/SHA1/SHA256)</option>
              </select>
            </label>
            <label class="fld">Verdict
              <select id="iocVerdict" class="ctrl">
                <option value="SUSPICIOUS" selected>SUSPICIOUS</option>
                <option value="MALICIOUS">MALICIOUS</option>
                <option value="BENIGN">BENIGN</option>
              </select>
            </label>
            <label class="fld">Expires on (optional; default 30d / 90d)<input id="iocExpiry" class="ctrl" type="date" /></label>
            <label class="fld">Analyst / Owner<input id="iocOwner" class="ctrl" value="SOC Analyst" /></label>
            <label class="fld">Related Case ID (optional)<input id="iocCase" class="ctrl" placeholder="CASE-..." /></label>
          </div>
          <label class="fld">Description / Rationale<textarea id="iocDesc" class="ctrl" rows="2" placeholder="Why is this IOC suspicious/malicious?"></textarea></label>
          <button class="btn btn-primary" onclick="addCustomIoc()">Save to Custom IOC DB</button>
          <span id="iocFormFb" class="muted" style="margin-left:10px;font-size:12px;"></span>
        </div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Lookup Custom IOC</h2><p>Test <code>ioc.lookup</code> directly against active (non-expired) records.</p></div></div>
        <div class="panel-body">
          <label class="fld">IOC to query<input id="iocLookupVal" class="ctrl" placeholder="Enter IP, domain, URL, email, or hash…" /></label>
          <button class="btn btn-primary" onclick="runIocLookup()">Lookup IOC</button>
          <pre id="iocLookupOut" class="hidden"></pre>
        </div>
      </section>
    </div>
    <section class="panel">
      <div class="panel-head"><div><h2>Custom IOC Repository</h2><p>Both analyst-uploaded and AI-agent auto-stored IOCs from triage history (persisted in SQLite).</p></div><button class="btn btn-sm" onclick="loadIocs()">Reload</button></div>
      <div class="panel-body" style="padding-bottom:8px;">
        <div class="filter-bar">
          <input id="iocSearch" class="ctrl" type="search" style="min-width:220px;" placeholder="Search IOC, description, case ID…" oninput="loadIocs()" />
          <select id="iocFType" class="ctrl" onchange="loadIocs()"><option value="">Type: All</option><option value="ip">IP</option><option value="domain">Domain</option><option value="url">URL</option><option value="email">Email</option><option value="hash">Hash</option></select>
          <select id="iocFSource" class="ctrl" onchange="loadIocs()"><option value="">Source: All</option><option value="ai_agent">AI Agent</option><option value="analyst">Analyst</option></select>
          <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);"><input id="iocFExp" type="checkbox" onchange="loadIocs()" /> Show expired</label>
        </div>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>IOC</th><th>Type</th><th>Verdict</th><th>Source</th><th>Description</th><th>Case / Rule</th><th>Hits</th><th>Expires</th><th>Action</th></tr></thead><tbody id="iocBody"><tr><td class="empty" colspan="9">No custom IOCs stored yet.</td></tr></tbody></table></div>
    </section>

    <section class="panel" style="margin-top:14px;">
      <div class="panel-head">
        <div><h2>AI Agent Request &amp; Upload History</h2><p>Live audit log of all <code>ioc.lookup</code>, <code>ioc.store</code> (AI auto-store &amp; analyst uploads), <code>ioc.delete</code>, and PBAC-denied requests.</p></div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span id="iocAuditStats" class="muted mono" style="font-size:11px;">0 lookups · 0 uploads</span>
          <select id="iocAuditFilter" class="ctrl" style="height:28px;font-size:11.5px;" onchange="renderAudit()">
            <option value="all">Action: All</option>
            <option value="ioc.lookup">Lookups (ioc.lookup)</option>
            <option value="ioc.store">Uploads / Stores (ioc.store)</option>
            <option value="ioc.delete">Deletes (ioc.delete)</option>
            <option value="denied">Denied (PBAC)</option>
          </select>
        </div>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Case / Actor</th><th>Playbook</th><th>Action / Tool</th><th>Lane</th><th>Status</th><th>Duration</th><th>Summary</th><th>Payload</th></tr></thead><tbody id="iocAuditBody"><tr><td class="empty" colspan="9">No Custom IOC requests recorded yet.</td></tr></tbody></table></div>
    </section>
  </div>

  <!-- TAB 8: DIGITAL TWIN (EDR / CMDB / IdP / ITSM / MAIL / ALLOWLIST) -->
  <div id="tab-twin" class="hidden">
    <div class="kpi-grid" style="margin-bottom:14px;">
      <div class="kpi"><span>CMDB Assets</span><strong id="tAssets">0</strong></div>
      <div class="kpi"><span>IdP Users</span><strong id="tUsers">0</strong></div>
      <div class="kpi"><span>ITSM Tickets</span><strong id="tTickets">0</strong></div>
      <div class="kpi"><span>Active Containments</span><strong id="tContain">0</strong></div>
    </div>

    <section class="panel">
      <div class="panel-head"><div><h2>Invoke Digital Twin tool (Operator)</h2><p>Test the 8 new offline enterprise adapter tools (EDR, CMDB, IdP, ITSM, Mail, Signed Allowlist). Calls are logged with playbook <code>OPERATOR</code>.</p></div></div>
      <div class="panel-body">
        <div class="filter-bar">
          <select id="twinToolSel" class="ctrl" style="min-width:260px;" onchange="updateTwinPlaceholder()">
            <option value="cmdb.get_asset_context">cmdb.get_asset_context (CMDB)</option>
            <option value="idp.get_user_context">idp.get_user_context (IdP)</option>
            <option value="itsm.lookup_ticket">itsm.lookup_ticket (ITSM)</option>
            <option value="ti.check_signed_allowlist">ti.check_signed_allowlist (Allowlist)</option>
            <option value="edr.get_process_details">edr.get_process_details (EDR)</option>
            <option value="edr.get_loaded_dlls">edr.get_loaded_dlls (EDR)</option>
            <option value="edr.get_open_sockets">edr.get_open_sockets (EDR)</option>
            <option value="mail.search_similar_campaign">mail.search_similar_campaign (Mail)</option>
          </select>
          <button class="btn btn-primary" type="button" onclick="runTwinTool()">Run Tool</button>
          <button class="btn" type="button" onclick="loadTwin()">Refresh Stats</button>
        </div>
        <textarea id="twinArgs" class="ctrl mono" rows="3" style="width:100%;font-size:12px;"></textarea>
        <pre id="twinOut" class="hidden" style="margin-top:10px;max-height:280px;overflow:auto;"></pre>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><div><h2>Stateful containment state (Write-Lane)</h2><p>Host isolations and user disables recorded via <code>/writeback/contain</code> (requires HITL write lane).</p></div><span id="twinContainCount" class="muted mono">0 record(s)</span></div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Type</th><th>Target</th><th>Action</th><th>Status</th><th>Case ID</th><th>Actor</th><th>Reason</th><th>Updated</th></tr></thead><tbody id="twinContainBody"><tr><td class="empty" colspan="8">No containment records yet.</td></tr></tbody></table></div>
    </section>

    <section class="panel">
      <div class="panel-head"><div><h2>Digital Twin AI &amp; operator activity history</h2><p>All <code>edr.*</code>, <code>cmdb.*</code>, <code>idp.*</code>, <code>itsm.*</code>, <code>mail.*</code>, and <code>ti.*</code> calls including PBAC denials.</p></div><span id="twinActCount" class="muted mono">0 call(s)</span></div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Case ID</th><th>Agent / Model</th><th>Playbook</th><th>Tool</th><th>Status</th><th>Duration</th><th>Summary</th><th>Details</th></tr></thead><tbody id="twinAuditBody"><tr><td class="empty" colspan="9">No Digital Twin calls yet.</td></tr></tbody></table></div>
    </section>
  </div>
</main>

<script>
let currentTab='overview',auditCache=[],overviewCache=null;
const SIEM_SAMPLES={
  'siem.search_events':'{"host":"win-wkst-14","since_hours":168,"limit":10}',
  'siem.get_process_tree':'{"host":"win-wkst-14","process_name":"powershell.exe","parent_process":"winword.exe","since_hours":24}',
  'siem.get_process_prevalence':'{"process_name":"powershell.exe","parent_process":"winword.exe","host":"win-wkst-14","since_hours":720}',
  'siem.get_host_timeline':'{"host":"win-wkst-14","since_hours":24,"limit":15}',
  'siem.correlate_user_email':'{"user":"CORP\\\\river","since_hours":48}'
};
function updateSiemPlaceholder(){document.getElementById('siemArgs').value=SIEM_SAMPLES[document.getElementById('siemToolSel').value]||'{}';}
updateSiemPlaceholder();

function hdrs(ct){const h={};if(ct)h['Content-Type']=ct;const t=document.getElementById('readToken').value.trim();if(t)h.Authorization='Bearer '+t;return h;}
async function api(url,opts={}){const r=await fetch(url,{...opts,headers:{...hdrs(opts.ct),...(opts.headers||{})}});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.detail||`HTTP ${r.status}`);return d;}
function esc(s){return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function fmtTime(v){if(!v)return'—';const d=new Date(v);return Number.isNaN(d.getTime())?v:d.toLocaleTimeString();}
function stChip(st){const s=String(st||'');if(s==='ok'||s==='completed'||s==='CONNECTED')return`<span class="chip ok">${esc(s)}</span>`;if(s==='error'||s==='failed'||s==='DISCONNECTED'||s==='denied_policy')return`<span class="chip red">${esc(s==='denied_policy'?'DENIED (PBAC)':s)}</span>`;return`<span class="chip amber">${esc(s)}</span>`;}

function switchTab(tab){
  const tabs=['overview','registry','siem','phish','cmd','vt','ioc','twin'];
  if(!tabs.includes(tab))tab='overview';
  currentTab=tab;
  for(const t of tabs)document.getElementById('tab-'+t).classList.toggle('hidden',t!==tab);
  document.querySelectorAll('.tab-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));
  document.querySelectorAll('.rail-btn').forEach(b=>b.classList.toggle('active',b.dataset.rail===tab));
  const titles={overview:'Overview & AI Requests',registry:'Tool Registry',siem:'SIEM Query Tool',phish:'PhishTool',cmd:'CMD Analyzer',vt:'VirusTotal',ioc:'Custom IOC Database',twin:'Digital Twin Adapters'};
  document.getElementById('breadcrumb').textContent=titles[tab];
  if(location.hash!=='#'+tab)history.replaceState(null,'','#'+tab);
  if(tab==='phish')loadPhish();
  if(tab==='ioc')loadIocs();
  if(tab==='twin')loadTwin();
}

function renderAudit(){
  const lane=document.getElementById('fLane').value,cat=document.getElementById('fCat').value,st=document.getElementById('fStatus').value,q=document.getElementById('fSearch').value.trim().toLowerCase();
  const rows=auditCache.filter(a=>{
    if(lane!=='all'&&a.lane!==lane)return false;
    if(cat!=='all'&&a.category!==cat)return false;
    if(st==='ok'&&a.status!=='ok')return false;
    if(st==='denied_policy'&&a.status!=='denied_policy')return false;
    if(st==='error'&&!['error','timeout'].includes(a.status))return false;
    if(q&&![a.case_id,a.agent_name,a.model_used,a.playbook_id,a.tool,a.summary,a.category].join(' ').toLowerCase().includes(q))return false;
    return true;
  });
  window.__auditStore = window.__auditStore || {};
  function inspectBtn(a){
    const k=`${a.timestamp||''}|${a.case_id||''}|${a.tool||''}|${a.duration_ms||''}`;
    window.__auditStore[k]=a;
    return `<button class="btn btn-sm" type="button" onclick="openAuditModal('${encodeURIComponent(k)}')">Inspect</button>`;
  }
  function agentCell(a){
    const ag=a.agent_name||(a.playbook_id==='OPERATOR'?'Gateway Operator UI':(a.playbook_id?`AI Agent (${a.playbook_id})`:'Unknown'));
    const md=a.model_used?`<div class="muted mono" style="font-size:10px;max-width:170px;overflow:hidden;text-overflow:ellipsis;" title="${esc(a.model_used)}">${esc(a.model_used)}</div>`:'';
    return `<div style="font-size:11.5px;color:#e2e8f0;">${esc(ag)}</div>${md}`;
  }
  const body=document.getElementById('auditBody');
  body.innerHTML=rows.length?rows.map(a=>`
    <tr>
      <td class="mono">${esc(fmtTime(a.timestamp))}</td>
      <td class="mono" style="color:var(--link);">${esc(a.case_id)}</td>
      <td>${agentCell(a)}</td>
      <td class="mono">${a.playbook_id?`<span class="chip blue">${esc(a.playbook_id)}</span>`:'—'}</td>
      <td class="mono">${esc(a.tool)}</td>
      <td><span class="chip ${a.lane==='write'?'red':(a.lane==='intel_write'?'amber':'blue')}">${esc(a.lane.toUpperCase())}</span></td>
      <td>${stChip(a.status)}</td>
      <td class="mono">${esc(a.duration_ms)} ms</td>
      <td class="wrap-cell">${esc(a.summary||a.detail||'—')}</td>
      <td>${inspectBtn(a)}</td>
    </tr>`).join(''):'<tr><td class="empty" colspan="10">No matching requests.</td></tr>';

  const siemRows=auditCache.filter(a=>a.category==='SIEM').slice(0,60);
  const siemCtEl=document.getElementById('siemActCount');if(siemCtEl)siemCtEl.textContent=`${siemRows.length} call(s)`;
  document.getElementById('siemAuditBody').innerHTML=siemRows.length?siemRows.map(a=>`
    <tr><td class="mono">${esc(fmtTime(a.timestamp))}</td><td class="mono" style="color:var(--link);">${esc(a.case_id)}</td><td class="mono">${esc(a.tool)}</td><td>${stChip(a.status)}</td><td class="mono">${esc(a.duration_ms)} ms</td><td class="wrap-cell">${esc(a.summary)}</td><td>${inspectBtn(a)}</td></tr>`).join(''):'<tr><td class="empty" colspan="7">No SIEM calls yet.</td></tr>';

  const cmdRows=auditCache.filter(a=>a.category==='CMD Analyzer').slice(0,40);
  document.getElementById('cmdAuditBody').innerHTML=cmdRows.length?cmdRows.map(a=>`
    <tr><td class="mono">${esc(fmtTime(a.timestamp))}</td><td class="mono" style="color:var(--link);">${esc(a.case_id)}</td><td>${stChip(a.status)}</td><td class="mono">${esc(a.duration_ms)} ms</td><td class="wrap-cell">${esc(a.summary)}</td><td>${inspectBtn(a)}</td></tr>`).join(''):'<tr><td class="empty" colspan="6">No CMD analyzer calls yet.</td></tr>';

  const vtRows=auditCache.filter(a=>a.tool==='vt.lookup_ioc').slice(0,40);
  document.getElementById('vtCalls').textContent=vtRows.length;
  document.getElementById('vtMal').textContent=vtRows.filter(a=>a.result?.verdict==='MALICIOUS').length;
  document.getElementById('vtAuditBody').innerHTML=vtRows.length?vtRows.map(a=>`
    <tr><td class="mono">${esc(fmtTime(a.timestamp))}</td><td class="mono" style="color:var(--link);">${esc(a.case_id)}</td><td class="mono">${a.playbook_id?`<span class="chip blue">${esc(a.playbook_id)}</span>`:'—'}</td><td>${stChip(a.status)}</td><td class="mono">${esc(a.duration_ms)} ms</td><td class="wrap-cell">${esc(a.summary)}</td><td>${inspectBtn(a)}</td></tr>`).join(''):'<tr><td class="empty" colspan="7">No VirusTotal lookups yet.</td></tr>';

  const allIocAud=auditCache.filter(a=>a.category==='Custom IOC'||String(a.tool||'').startsWith('ioc.'));
  const iocLkCt=allIocAud.filter(a=>a.tool==='ioc.lookup').length;
  const iocStCt=allIocAud.filter(a=>a.tool==='ioc.store').length;
  const iocDnCt=allIocAud.filter(a=>a.status==='denied_policy').length;
  const iocStEl=document.getElementById('iocAuditStats');
  if(iocStEl)iocStEl.textContent=`${iocLkCt} lookup(s) · ${iocStCt} upload(s)${iocDnCt?` · ${iocDnCt} denied`:''}`;
  const iocAf=document.getElementById('iocAuditFilter')?.value||'all';
  const iocRows=allIocAud.filter(a=>{
    if(iocAf==='denied')return a.status==='denied_policy';
    if(iocAf!=='all')return a.tool===iocAf;
    return true;
  }).slice(0,80);
  const iocAb=document.getElementById('iocAuditBody');
  if(iocAb)iocAb.innerHTML=iocRows.length?iocRows.map(a=>`
    <tr>
      <td class="mono">${esc(fmtTime(a.timestamp))}</td>
      <td class="mono" style="color:var(--link);">${esc(a.case_id)}</td>
      <td class="mono">${a.playbook_id?`<span class="chip blue">${esc(a.playbook_id)}</span>`:'—'}</td>
      <td class="mono">${esc(a.tool)}</td>
      <td><span class="chip ${a.lane==='intel_write'?'amber':'blue'}">${esc(String(a.lane||'read').toUpperCase())}</span></td>
      <td>${stChip(a.status)}</td>
      <td class="mono">${esc(a.duration_ms)} ms</td>
      <td class="wrap-cell">${esc(a.summary||a.detail||'—')}</td>
      <td>${inspectBtn(a)}</td>
    </tr>`).join(''):'<tr><td class="empty" colspan="9">No Custom IOC requests match this filter.</td></tr>';

  const twinPrefixes=['edr.','cmdb.','idp.','itsm.','mail.','ti.'];
  const twinRows=auditCache.filter(a=>twinPrefixes.some(p=>String(a.tool||'').startsWith(p))).slice(0,80);
  const tAct=document.getElementById('twinActCount');if(tAct)tAct.textContent=`${twinRows.length} call(s)`;
  const tBody=document.getElementById('twinAuditBody');
  if(tBody)tBody.innerHTML=twinRows.length?twinRows.map(a=>`
    <tr>
      <td class="mono">${esc(fmtTime(a.timestamp))}</td>
      <td class="mono" style="color:var(--link);">${esc(a.case_id)}</td>
      <td>${agentCell(a)}</td>
      <td class="mono">${a.playbook_id?`<span class="chip blue">${esc(a.playbook_id)}</span>`:'—'}</td>
      <td class="mono">${esc(a.tool)}</td>
      <td>${stChip(a.status)}</td>
      <td class="mono">${esc(a.duration_ms)} ms</td>
      <td class="wrap-cell">${esc(a.summary||a.detail||'—')}</td>
      <td>${inspectBtn(a)}</td>
    </tr>`).join(''):'<tr><td class="empty" colspan="9">No Digital Twin calls yet.</td></tr>';
}

let __lastRegistrySig='';
function renderRegistry(tools){
  const sig=(tools||[]).map(t=>`${t.name}:${t.backend_status}`).join('|');
  if(sig===__lastRegistrySig)return;
  __lastRegistrySig=sig;
  const grid=document.getElementById('toolGrid');
  grid.innerHTML=tools.map(t=>`
    <article class="tool-card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <h3>${esc(t.name)}</h3>
        <div style="display:flex;gap:5px;"><span class="chip blue">${esc(t.category||'Tool')}</span>${stChip(t.backend_status)}</div>
      </div>
      <p class="muted" style="margin:6px 0 8px;">${esc(t.description)}</p>
      <div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:6px;align-items:center;"><span class="muted">Allowed playbooks:</span>${(t.allowed_playbooks||[]).map(p=>`<span class="chip blue mono">${esc(p)}</span>`).join('')||'<span class="muted">None</span>'}</div>
      <div class="muted mono" style="margin-bottom:6px;">Calls: ${t.stats.calls} · Errors: ${t.stats.errors} · Avg: ${t.stats.avg_ms!=null?t.stats.avg_ms+' ms':'—'}</div>
      <details><summary style="color:var(--link);cursor:pointer;font-size:11.5px;">Parameters schema</summary><pre>${esc(JSON.stringify(t.parameters,null,2))}</pre></details>
    </article>`).join('');
}

async function refreshAll(){
  try{
    const [ov,aud]=await Promise.all([api('/api/overview'),api('/audit?limit=150')]);
    overviewCache=ov;auditCache=aud.audit||[];
    const h=ov.health||{},as=ov.audit_summary||{},ps=ov.phish_stats||{},inf=ov.in_flight||[];
    document.getElementById('kTools').textContent=(ov.tools||[]).length;
    document.getElementById('kFlight').textContent=inf.length;
    document.getElementById('kTotal').textContent=as.total??0;
    document.getElementById('kRead').textContent=as.read_count??0;
    document.getElementById('kWrite').textContent=as.write_count??0;
    document.getElementById('kErr').textContent=as.error_count??0;
    document.getElementById('kPhishQ').textContent=ps.queued??0;
    document.getElementById('toolCountPill').textContent=(ov.tools||[]).length;
    const ip=document.getElementById('inFlightPill');ip.textContent=inf.length;ip.classList.toggle('zero',inf.length===0);
    const pq=document.getElementById('phishQueuePill');pq.textContent=(ps.queued||0)+(ps.processing||0);pq.classList.toggle('zero',((ps.queued||0)+(ps.processing||0))===0);
    const iocActive=(h.ioc_stats?.active??0);
    const iocPill=document.getElementById('iocCountPill');if(iocPill){iocPill.textContent=iocActive;iocPill.classList.toggle('zero',iocActive===0);}

    const sc=document.getElementById('siemChip');const ss=h.backends?.siem?.status||'—';sc.textContent='SIEM '+ss;sc.className='chip '+(ss==='CONNECTED'?'ok':'red');
    const pc=document.getElementById('phishChip');const pst=h.backends?.phishtool?.status||'—';pc.textContent='PhishTool '+pst;pc.className='chip '+(pst==='CONNECTED'?'ok':'red');
    const vc=document.getElementById('vtChip');const vst=h.backends?.virustotal?.status||'—';vc.textContent='VT '+(vst==='CONNECTED'?'OK':vst);vc.className='chip '+(vst==='CONNECTED'?'ok':'amber');
    const vk=document.getElementById('vtKeyChip');if(vk){vk.textContent=vst==='CONNECTED'?'API key vaulted (hidden)':'Not configured';vk.className='chip '+(vst==='CONNECTED'?'ok':'amber');}
    const vcc=document.getElementById('vtCached');if(vcc)vcc.textContent=h.vt_cache_entries??0;
    const pbc=document.getElementById('pbacChip');if(pbc){pbc.textContent=h.playbook_policy_enforced?'PBAC ENFORCED':'PBAC OPTIONAL';pbc.className='chip '+(h.playbook_policy_enforced?'ok':'amber');}

    document.getElementById('inFlightBody').innerHTML=inf.length?inf.map(x=>`
      <tr><td class="mono">${esc(x.call_id)}</td><td class="mono" style="color:var(--link);">${esc(x.case_id)}</td><td><div style="font-size:11.5px;">${esc(x.agent_name||'AI Agent')}</div>${x.model_used?`<div class="muted mono" style="font-size:10px;">${esc(x.model_used)}</div>`:''}</td><td class="mono">${esc(x.tool)}</td><td>${esc(x.category)}</td><td><span class="chip blue">READ</span></td><td class="mono">${esc(fmtTime(x.started_at))}</td></tr>`).join(''):'<tr><td class="empty" colspan="7">No active in-flight calls.</td></tr>';

    renderAudit();
    renderRegistry(ov.tools||[]);
    if(currentTab==='phish')loadPhish();
    if(currentTab==='twin')loadTwin();
    document.getElementById('errBanner').textContent='';
  }catch(e){document.getElementById('errBanner').textContent='Gateway error: '+e.message;}
}

async function runSiemTool(){
  const out=document.getElementById('siemOut');out.classList.remove('hidden');out.textContent='Running…';
  try{
    const tool=document.getElementById('siemToolSel').value;
    const args=JSON.parse(document.getElementById('siemArgs').value||'{}');
    const res=await api(`/tools/${encodeURIComponent(tool)}/invoke`,{method:'POST',ct:'application/json',body:JSON.stringify({case_id:'gateway-ui',playbook_id:'OPERATOR',arguments:args})});
    out.textContent=JSON.stringify(res,null,2);
    refreshAll();
  }catch(e){out.textContent='Error: '+e.message;}
}

async function runCmdTool(){
  const out=document.getElementById('cmdOut');out.classList.remove('hidden');out.textContent='Analyzing…';
  try{
    const res=await api('/tools/cmd.analyze_commandline/invoke',{method:'POST',ct:'application/json',body:JSON.stringify({case_id:'gateway-ui',playbook_id:'OPERATOR',arguments:{parent_process:document.getElementById('cmdParent').value,process_name:document.getElementById('cmdProc').value,command_line:document.getElementById('cmdLine').value}})});
    out.textContent=JSON.stringify(res.result,null,2);
    refreshAll();
  }catch(e){out.textContent='Error: '+e.message;}
}

async function loadPhish(){
  try{
    const [st,hist]=await Promise.all([api('/api/phish/stats'),api('/api/phish/history?limit=40')]);
    document.getElementById('pQueued').textContent=st.queued??0;
    document.getElementById('pProc').textContent=st.processing??0;
    document.getElementById('pComp').textContent=st.completed_total??0;
    document.getElementById('pFail').textContent=st.failed_total??0;
    const wc=document.getElementById('phishWorkerChip');wc.textContent='Worker: '+(st.worker_status||'—');wc.className='chip '+(st.worker_status==='running'?'ok':'amber');
    const jobs=hist.jobs||[];
    document.getElementById('phishBody').innerHTML=jobs.length?jobs.map(j=>`
      <tr style="cursor:pointer;" onclick="inspectPhishJob('${esc(j.job_id)}')">
        <td class="mono" style="color:var(--link);">${esc(j.job_id)}</td>
        <td>${esc(j.kind||'—')}</td>
        <td>${stChip(j.status)}</td>
        <td class="mono">${j.report_summary?.risk_score!=null?j.report_summary.risk_score+' ('+esc(j.report_summary.severity||'')+')':'—'}</td>
        <td class="mono">${esc(fmtTime(j.submitted_at))}</td>
      </tr>`).join(''):'<tr><td class="empty" colspan="5">No PhishTool jobs yet.</td></tr>';
  }catch(e){document.getElementById('phishBody').innerHTML=`<tr><td class="empty" colspan="5">${esc(e.message)}</td></tr>`;}
}

async function inspectPhishJob(id){
  const panel=document.getElementById('phishReportPanel'),pre=document.getElementById('phishReportPre');
  panel.classList.remove('hidden');document.getElementById('phishReportTitle').textContent='PhishTool Job: '+id;pre.textContent='Loading…';
  try{const d=await api('/api/phish/result/'+encodeURIComponent(id));pre.textContent=JSON.stringify(d,null,2);}
  catch(e){pre.textContent='Error: '+e.message;}
}

async function submitPhish(){
  const fb=document.getElementById('phishFeedback'),file=document.getElementById('emlFile').files[0];
  fb.textContent='Submitting…';
  try{
    let payload;
    if(file){
      const buf=await file.arrayBuffer();let bin='';const bytes=new Uint8Array(buf);
      for(let i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
      payload={eml_base64:btoa(bin)};
    }else{payload=JSON.parse(document.getElementById('phishJson').value);}
    const d=await api('/api/phish/submit',{method:'POST',ct:'application/json',body:JSON.stringify(payload)});
    fb.textContent='Queued job: '+d.job_id;document.getElementById('emlFile').value='';
    setTimeout(()=>{loadPhish();refreshAll();},800);
  }catch(e){fb.textContent='Error: '+e.message;}
}

async function runVtTool(){
  const out=document.getElementById('vtOut');out.classList.remove('hidden');out.textContent='Querying VirusTotal…';
  try{
    const res=await api('/tools/vt.lookup_ioc/invoke',{method:'POST',ct:'application/json',body:JSON.stringify({case_id:'gateway-ui',playbook_id:'OPERATOR',arguments:{ioc:document.getElementById('vtIoc').value,ioc_type:document.getElementById('vtType').value}})});
    out.textContent=JSON.stringify(res.result,null,2);
    refreshAll();
  }catch(e){out.textContent='Error: '+e.message;}
}

async function loadIocs(){
  try{
    const qs=new URLSearchParams();
    const q=document.getElementById('iocSearch')?.value.trim();if(q)qs.set('q',q);
    const t=document.getElementById('iocFType')?.value;if(t)qs.set('ioc_type',t);
    const s=document.getElementById('iocFSource')?.value;if(s)qs.set('source',s);
    if(document.getElementById('iocFExp')?.checked)qs.set('include_expired','true');
    const d=await api('/api/iocs?'+qs.toString());
    const st=d.stats||{};
    document.getElementById('iocActive').textContent=st.active??0;
    document.getElementById('iocAi').textContent=st.ai_added??0;
    document.getElementById('iocAnalyst').textContent=st.analyst_added??0;
    document.getElementById('iocHits').textContent=st.total_hits??0;
    document.getElementById('iocExpired').textContent=st.expired??0;
    const rows=d.iocs||[];
    document.getElementById('iocBody').innerHTML=rows.length?rows.map(r=>{
      const vCls=r.verdict==='MALICIOUS'?'red':(r.verdict==='BENIGN'?'ok':'amber');
      const sCls=r.source==='ai_agent'?'blue':'';
      const tier=String(r.trust_tier||'PROVISIONAL').toUpperCase();
      const tCls=tier==='VERIFIED'?'ok':'amber';
      const corr=Number(r.corroboration_count||1);
      const verifyBtn=tier!=='VERIFIED'?`<button class="btn btn-sm" style="margin-right:4px;" onclick="verifyIoc(${r.id})">Verify</button>`:'';
      const expStr=String(r.expires_at||'').slice(0,10);
      const expBadge=r.expired?' <span class="chip red">EXPIRED</span>':'';
      return `<tr>
        <td class="mono wrap-cell" style="max-width:220px;">${esc(r.ioc)}</td>
        <td class="mono">${esc(r.ioc_type)}</td>
        <td><span class="chip ${vCls}">${esc(r.verdict)}</span> <span class="chip ${tCls}" title="Corroborations: ${corr}">${esc(tier)}${corr>1?' ×'+corr:''}</span></td>
        <td><span class="chip ${sCls}">${esc(r.source==='ai_agent'?'AI Agent':'Analyst')}</span></td>
        <td class="wrap-cell">${esc(r.description)}</td>
        <td class="mono" style="font-size:11px;">${esc(r.case_id||'—')}${r.playbook_id?' · '+esc(r.playbook_id):''}</td>
        <td class="mono">${esc(r.hit_count??0)}</td>
        <td class="mono">${esc(expStr)}${expBadge}</td>
        <td style="white-space:nowrap;">${verifyBtn}<button class="btn btn-sm" onclick="deleteIoc(${r.id})">Delete</button></td>
      </tr>`;
    }).join(''):'<tr><td class="empty" colspan="9">No custom IOCs match the current filters.</td></tr>';
  }catch(e){document.getElementById('iocBody').innerHTML=`<tr><td class="empty" colspan="9">${esc(e.message)}</td></tr>`;}
}

async function addCustomIoc(){
  const fb=document.getElementById('iocFormFb');fb.textContent='Saving…';
  try{
    const body={
      ioc:document.getElementById('iocVal').value,
      ioc_type:document.getElementById('iocTypeSel').value,
      verdict:document.getElementById('iocVerdict').value,
      expires_at:document.getElementById('iocExpiry').value||null,
      created_by:document.getElementById('iocOwner').value||'SOC Analyst',
      case_id:document.getElementById('iocCase').value||'',
      description:document.getElementById('iocDesc').value,
    };
    const res=await api('/api/iocs',{method:'POST',ct:'application/json',body:JSON.stringify(body)});
    fb.textContent=`${res.action}: ${res.ioc} (expires ${String(res.expires_at).slice(0,10)})`;
    document.getElementById('iocVal').value='';document.getElementById('iocDesc').value='';
    loadIocs();refreshAll();
  }catch(e){fb.textContent='Error: '+e.message;}
}

async function runIocLookup(){
  const out=document.getElementById('iocLookupOut');out.classList.remove('hidden');out.textContent='Searching Custom IOC DB…';
  try{
    const res=await api('/tools/ioc.lookup/invoke',{method:'POST',ct:'application/json',body:JSON.stringify({case_id:'gateway-ui',playbook_id:'OPERATOR',arguments:{ioc:document.getElementById('iocLookupVal').value}})});
    out.textContent=JSON.stringify(res.result,null,2);
    loadIocs();refreshAll();
  }catch(e){out.textContent='Error: '+e.message;}
}

async function verifyIoc(id){
  try{await api('/api/iocs/'+id+'/verify',{method:'POST',ct:'application/json',body:JSON.stringify({reviewer:'SOC Analyst'})});loadIocs();refreshAll();}
  catch(e){alert('Verify failed: '+e.message);}
}
async function deleteIoc(id){
  try{await api('/api/iocs/'+id,{method:'DELETE'});loadIocs();refreshAll();}
  catch(e){alert('Delete failed: '+e.message);}
}

const TWIN_SAMPLES={
  'cmdb.get_asset_context':'{"host":"win-srv-04"}',
  'idp.get_user_context':'{"username":"frank"}',
  'itsm.lookup_ticket':'{"ticket_id":"INC0048291"}',
  'ti.check_signed_allowlist':'{"image_path":"C:\\\\Windows\\\\System32\\\\svchost.exe","signature":"Microsoft Windows","signed":true}',
  'edr.get_process_details':'{"host":"win-srv-04","process_name":"rundll32.exe","since_hours":168}',
  'edr.get_loaded_dlls':'{"host":"win-srv-04","since_hours":168}',
  'edr.get_open_sockets':'{"host":"win-srv-04","since_hours":168}',
  'mail.search_similar_campaign':'{"sender_domain":"m365-reset.invalid","since_hours":168}'
};
function updateTwinPlaceholder(){const s=document.getElementById('twinToolSel');if(s)document.getElementById('twinArgs').value=TWIN_SAMPLES[s.value]||'{}';}
updateTwinPlaceholder();
async function loadTwin(){
  try{
    const d=await api('/api/twin/stats');
    const st=d.stats||{};
    document.getElementById('tAssets').textContent=st.assets??0;
    document.getElementById('tUsers').textContent=st.users??0;
    document.getElementById('tTickets').textContent=st.tickets??0;
    document.getElementById('tContain').textContent=st.active_containments??0;
    const rows=d.containment||[];
    document.getElementById('twinContainCount').textContent=`${rows.length} record(s)`;
    document.getElementById('twinContainBody').innerHTML=rows.length?rows.map(r=>`
      <tr><td class="mono">${esc(r.target_type)}</td><td class="mono"><strong>${esc(r.target_val)}</strong></td><td><span class="chip ${r.status==='ACTIVE'?'red':'amber'}">${esc(r.action)}</span></td><td>${stChip(r.status)}</td><td class="mono">${esc(r.case_id||'—')}</td><td>${esc(r.actor||'—')}</td><td class="wrap-cell">${esc(r.reason||'—')}</td><td class="mono">${esc(fmtTime(r.updated_at))}</td></tr>`).join(''):'<tr><td class="empty" colspan="8">No containment records yet.</td></tr>';
  }catch(e){document.getElementById('errBanner').textContent='Digital Twin error: '+e.message;}
}
async function runTwinTool(){
  const out=document.getElementById('twinOut');out.classList.remove('hidden');out.textContent='Running…';
  try{
    const tool=document.getElementById('twinToolSel').value;
    const args=JSON.parse(document.getElementById('twinArgs').value||'{}');
    const res=await api(`/tools/${encodeURIComponent(tool)}/invoke`,{method:'POST',ct:'application/json',body:JSON.stringify({case_id:'gateway-ui',playbook_id:'OPERATOR',agent_name:'Gateway Operator UI',arguments:args})});
    out.textContent=JSON.stringify(res,null,2);
    refreshAll();
  }catch(e){out.textContent='Error: '+e.message;}
}

const ih=(location.hash||'').replace('#','');if(['overview','registry','siem','phish','cmd','vt','ioc','twin'].includes(ih))switchTab(ih);
function openAuditModal(encKey){
  const a=(window.__auditStore||{})[decodeURIComponent(encKey)];
  if(!a)return;
  let modal=document.getElementById('auditJsonModal');
  if(!modal){
    modal=document.createElement('div');
    modal.id='auditJsonModal';
    modal.style.cssText='position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,0.72);display:flex;align-items:center;justify-content:center;padding:20px;';
    modal.innerHTML=`
      <div style="background:#0f172a;border:1px solid #334155;border-radius:10px;width:min(900px,96vw);max-height:85vh;display:flex;flex-direction:column;box-shadow:0 20px 50px rgba(0,0,0,0.6);">
        <div style="display:flex;justify-content:space-between;align-items:center;padding:12px 16px;border-bottom:1px solid #1e293b;gap:10px;">
          <div><strong id="auditModalTitle" style="color:#f8fafc;font-size:14px;">Call Details</strong><div id="auditModalMeta" class="muted mono" style="font-size:11px;margin-top:2px;"></div></div>
          <div style="display:flex;gap:8px;"><button class="btn btn-sm" id="auditModalCopy" type="button">Copy JSON</button><button class="btn btn-sm" id="auditModalClose" type="button">Close</button></div>
        </div>
        <pre id="auditModalPre" style="margin:0;padding:14px 16px;overflow:auto;font-size:12px;line-height:1.45;color:#e2e8f0;background:#020617;border-radius:0 0 10px 10px;max-height:72vh;"></pre>
      </div>`;
    modal.addEventListener('click',e=>{if(e.target===modal)modal.style.display='none';});
    document.body.appendChild(modal);
    document.getElementById('auditModalClose').addEventListener('click',()=>{modal.style.display='none';});
    document.getElementById('auditModalCopy').addEventListener('click',async()=>{
      try{await navigator.clipboard.writeText(document.getElementById('auditModalPre').textContent);document.getElementById('auditModalCopy').textContent='Copied';setTimeout(()=>document.getElementById('auditModalCopy').textContent='Copy JSON',1200);}catch(_){}
    });
    document.addEventListener('keydown',e=>{if(e.key==='Escape'&&modal.style.display==='flex')modal.style.display='none';});
  }
  document.getElementById('auditModalTitle').textContent=`${a.tool||'Tool'} — ${a.case_id||''}`;
  document.getElementById('auditModalMeta').textContent=`${fmtTime(a.timestamp)} · agent: ${a.agent_name||'—'}${a.model_used?' · model: '+a.model_used:''} · status: ${a.status} · lane: ${a.lane} · ${a.duration_ms} ms${a.playbook_id?' · '+a.playbook_id:''}`;
  document.getElementById('auditModalPre').textContent=JSON.stringify({agent_name:a.agent_name,model_used:a.model_used,playbook_id:a.playbook_id,summary:a.summary||a.detail||'',arguments:a.arguments,result:a.result},null,2);
  modal.style.display='flex';
}
refreshAll();setInterval(refreshAll,3000);
</script></body></html>"""
