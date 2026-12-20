"""Canonical log normalizer for VaultSOC (Windows NXLog/ECS, Linux Sysmon XML, auditd, Zeek).

Pure Python stdlib (no external dependencies) so it can be shared between
`splunk/app.py` and offline `benchmarks/` scripts.
"""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Iterator

# ---------------------------------------------------------------------------
# Auditd parsing
# ---------------------------------------------------------------------------
AUDITD_HEADER_RE = re.compile(
    r"^type=(?P<type>[A-Z0-9_]+)\s+msg=audit\((?P<ts>[^)]+):(?P<serial>\d+)\)\s*:\s*(?P<body>.*)$"
)
AUDITD_KV_RE = re.compile(
    r'(?P<key>[A-Za-z0-9_-]+)=(?:"(?P<qval>[^"]*)"|(?P<val>\S+))'
)
HEX_RE = re.compile(r"^[0-9A-Fa-f]{4,}$")

# ---------------------------------------------------------------------------
# Sysmon / Windows EventID -> Sigma category bucket mapping
# ---------------------------------------------------------------------------
SYSMON_EID_TO_CATEGORIES: dict[str, tuple[str, ...]] = {
    "1": ("process_creation",),
    "2": ("file_change",),
    "3": ("network_connection",),
    "5": ("process_termination",),
    "6": ("driver_load",),
    "7": ("image_load",),
    "8": ("create_remote_thread",),
    "9": ("raw_access_thread",),
    "10": ("process_access",),
    "11": ("file_event",),
    "12": ("registry_event", "registry_add", "registry_delete"),
    "13": ("registry_event", "registry_set"),
    "14": ("registry_event", "registry_rename"),
    "15": ("create_stream_hash",),
    "16": ("sysmon_status",),
    "17": ("pipe_created",),
    "18": ("pipe_created",),
    "19": ("wmi_event",),
    "20": ("wmi_event",),
    "21": ("wmi_event",),
    "22": ("dns_query",),
    "23": ("file_delete",),
    "24": ("clipboard_capture",),
    "25": ("process_tampering",),
    "26": ("file_delete",),
    "255": ("sysmon_error",),
}


def decode_hex_proctitle(value: str) -> str:
    """Decode Linux auditd hex-encoded proctitle/argv strings safely."""
    s = value.strip()
    if len(s) % 2 == 0 and HEX_RE.match(s):
        try:
            raw = bytes.fromhex(s).replace(b"\x00", b" ")
            text = raw.decode("utf-8", errors="replace").strip()
            if text:
                printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\t\n")
                if printable / len(text) >= 0.85:
                    return text
        except ValueError:
            pass
    return value


def _parse_auditd_timestamp(ts_raw: str) -> str:
    """Convert epoch (`1793036923.965`) or `MM/DD/YYYY HH:MM:SS.fff` to ISO-8601."""
    s = ts_raw.strip()
    try:
        epoch = float(s)
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return s


def parse_auditd_line(line: str, *, host: str = "linux-host") -> dict[str, Any] | None:
    """Parse a single Linux auditd log line into a Sigma-friendly dict."""
    s = line.strip()
    if not s:
        return None
    m = AUDITD_HEADER_RE.match(s)
    if not m:
        return None

    rec_type = m.group("type")
    ts_raw = m.group("ts")
    serial = m.group("serial")
    body = m.group("body").strip()
    audit_id = f"{ts_raw}:{serial}"

    fields: dict[str, Any] = {
        "type": rec_type,
        "audit_id": audit_id,
        "EventID": rec_type,
        "Channel": "auditd",
        "Computer": host,
        "Hostname": host,
        "UtcTime": _parse_auditd_timestamp(ts_raw),
        "_os": "linux",
        "_product": "linux",
        "_service": "auditd",
        "_source": "auditd",
        "_raw": s,
    }

    if rec_type == "PROCTITLE":
        # PROCTITLE body is a single `proctitle=...` field that may contain spaces and `=`
        if body.startswith("proctitle="):
            raw_pt = body[len("proctitle=") :]
            decoded = decode_hex_proctitle(raw_pt.strip('"'))
            fields["proctitle"] = decoded
            fields["CommandLine"] = decoded
            first_tok = decoded.split(None, 1)[0] if decoded else ""
            if first_tok:
                fields["Image"] = first_tok
        else:
            fields["proctitle"] = body
        return fields

    for km in AUDITD_KV_RE.finditer(body):
        key = km.group("key")
        val = km.group("qval") if km.group("qval") is not None else km.group("val")
        fields[key] = val

    # Reconstruct CommandLine for EXECVE records (a0, a1, ...)
    if rec_type == "EXECVE":
        args: list[str] = []
        idx = 0
        while f"a{idx}" in fields:
            args.append(decode_hex_proctitle(str(fields[f"a{idx}"])))
            idx += 1
        if args:
            cmd = " ".join(args)
            fields["CommandLine"] = cmd
            fields["Image"] = args[0]
    elif rec_type == "SYSCALL":
        if "exe" in fields:
            fields["Image"] = fields["exe"]
    elif rec_type == "PATH":
        if "name" in fields:
            fields["TargetFilename"] = fields["name"]

    return fields


class AuditdCorrelator:
    """Lightweight sliding-window correlator resolving `PATH` relative names via `CWD`."""

    def __init__(self, max_cache: int = 2048) -> None:
        self._cwd_by_id: dict[str, str] = {}
        self._order: list[str] = []
        self._max_cache = max_cache

    def _remember_cwd(self, audit_id: str, cwd: str) -> None:
        if audit_id not in self._cwd_by_id:
            self._order.append(audit_id)
            if len(self._order) > self._max_cache:
                old = self._order.pop(0)
                self._cwd_by_id.pop(old, None)
        self._cwd_by_id[audit_id] = cwd

    def enrich(self, record: dict[str, Any]) -> dict[str, Any]:
        """Attach `cwd` and normalize relative `PATH.name` when sharing an `audit_id`."""
        audit_id = str(record.get("audit_id") or "")
        if not audit_id:
            return record
        rec_type = record.get("type")
        if rec_type == "CWD" and record.get("cwd"):
            self._remember_cwd(audit_id, str(record["cwd"]))
        elif rec_type == "PATH":
            cwd = self._cwd_by_id.get(audit_id)
            if cwd:
                record["cwd"] = cwd
                name = str(record.get("name") or "")
                if name and not name.startswith("/"):
                    joined = os.path.normpath(os.path.join(cwd, name))
                    record["name"] = joined
                    record["TargetFilename"] = joined
        return record


# ---------------------------------------------------------------------------
# Sysmon-for-Linux (and Windows Event XML) parsing
# ---------------------------------------------------------------------------
def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_sysmon_xml_line(line: str) -> dict[str, Any] | None:
    """Parse a single-line Sysmon XML `<Event>...</Event>` (Linux or Windows)."""
    s = line.strip()
    if not s.startswith("<Event"):
        return None
    try:
        root = ET.fromstring(s)
    except ET.ParseError:
        return None

    fields: dict[str, Any] = {}
    for child in root:
        cname = _strip_ns(child.tag)
        if cname == "System":
            for sc in child:
                sname = _strip_ns(sc.tag)
                if sname == "Provider":
                    if sc.attrib.get("Name"):
                        fields["ProviderName"] = sc.attrib["Name"]
                elif sname == "TimeCreated":
                    if sc.attrib.get("SystemTime"):
                        fields["UtcTime"] = sc.attrib["SystemTime"]
                        fields["EventTime"] = sc.attrib["SystemTime"]
                elif sname == "Security":
                    if sc.attrib.get("UserId") is not None:
                        fields["UserId"] = sc.attrib["UserId"]
                elif sname == "Execution":
                    if sc.attrib.get("ProcessID"):
                        fields.setdefault("ExecutionProcessID", sc.attrib["ProcessID"])
                else:
                    if sc.text is not None:
                        fields[sname] = sc.text.strip()
        elif cname == "EventData":
            for dc in child:
                if _strip_ns(dc.tag) == "Data":
                    key = dc.attrib.get("Name")
                    if key:
                        fields[key] = (dc.text or "").strip()

    channel = str(fields.get("Channel") or "")
    provider = str(fields.get("ProviderName") or "")
    is_linux = "linux" in channel.lower() or "linux" in provider.lower()
    if not is_linux:
        # Fallback heuristic: POSIX Image path
        img = str(fields.get("Image") or "")
        if img.startswith("/"):
            is_linux = True

    fields.setdefault("Hostname", fields.get("Computer", "unknown-host"))
    if is_linux:
        fields["_os"] = "linux"
        fields["_product"] = "linux"
        fields["_service"] = "sysmon"
        fields["_source"] = "sysmon_linux"
    else:
        fields["_os"] = "windows"
        fields["_product"] = "windows"
        fields["_service"] = "sysmon" if "sysmon" in channel.lower() else ""
        fields["_source"] = "sysmon_windows"
    return fields


# ---------------------------------------------------------------------------
# JSON event normalization (Windows NXLog, Winlogbeat/ECS, Zeek)
# ---------------------------------------------------------------------------
def _nested_get(obj: Any, *keys: str) -> Any:
    cur = obj
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def _infer_zeek_service(event: dict[str, Any], member_name: str = "") -> str | None:
    """Detect Zeek JSON logs and return the Zeek service (`conn`, `dns`, `http`, ...)."""
    path_val = event.get("_path")
    if isinstance(path_val, str) and path_val:
        return path_val.lower().strip()
    if "uid" in event and ("id.orig_h" in event or "id.resp_h" in event or "ts" in event):
        base = os.path.basename(member_name).lower()
        for ext in (".log.gz", ".log", ".json", ".ndjson"):
            if base.endswith(ext):
                base = base[: -len(ext)]
        # e.g. apt29_day1_zeek_http -> http
        for known in (
            "conn", "dns", "http", "ssl", "files", "smb_files", "smb_mapping",
            "smb", "kerberos", "x509", "notice", "dce_rpc", "ntlm", "rdp", "ssh",
            "smtp", "dhcp", "weird", "pe",
        ):
            if base == known or base.endswith("_" + known) or base.endswith("-" + known) or base.startswith(known + "."):
                return known
        return "conn" if "proto" in event else "zeek"
    return None


def normalize_json_event(event: dict[str, Any], *, member_name: str = "") -> dict[str, Any]:
    """Normalize NXLog, Winlogbeat/ECS, or Zeek JSON into a flat Sigma-ready dict."""
    # Fast check: already tagged
    if "_product" in event:
        return event

    # 1. Email JSON events
    ds_low = str(event.get("datasource") or event.get("sourcetype") or "").lower()
    if ds_low == "email" or ("sender" in event and ("subject" in event or "recipient" in event or "body_text" in event)):
        out = dict(event)
        out["_os"] = "email"
        out["_product"] = "email"
        out["_service"] = "inbound"
        out["_source"] = "email"
        sender = str(out.get("sender") or out.get("from") or "").strip().lower()
        reply_to = str(out.get("reply_to") or out.get("reply-to") or "").strip().lower()
        s_dom = sender.rsplit("@", 1)[1] if "@" in sender else ""
        r_dom = reply_to.rsplit("@", 1)[1] if "@" in reply_to else ""
        out["reply_to_mismatch"] = "true" if (s_dom and r_dom and s_dom != r_dom) else "false"
        out.setdefault("body_text", str(out.get("body") or out.get("content") or ""))
        out.setdefault("attachment", str(out.get("attachment_name") or out.get("filename") or ""))
        out.setdefault("auth_result", str(out.get("auth_results") or ""))
        urls = out.get("urls") or []
        if isinstance(urls, list):
            out["urls_text"] = " ".join(str(u) for u in urls) + " " + str(out.get("body_text") or "")
        else:
            out["urls_text"] = str(urls) + " " + str(out.get("body_text") or "")
        out["has_link"] = "true" if (out.get("has_link") is True or str(out.get("has_link")).lower() == "true" or "http://" in out["urls_text"].lower() or "https://" in out["urls_text"].lower()) else "false"
        out["has_attachment"] = "true" if (out.get("has_attachment") is True or str(out.get("has_attachment")).lower() == "true" or bool(out["attachment"])) else "false"
        return out

    # 2. Zeek JSON
    zeek_svc = _infer_zeek_service(event, member_name=member_name)
    if zeek_svc:
        out = dict(event)
        out["_os"] = "network"
        out["_product"] = "zeek"
        out["_service"] = zeek_svc
        out["_source"] = f"zeek_{zeek_svc}"
        return out

    # 2. Winlogbeat / ECS nested format (e.g., APT3 CALDERA)
    if isinstance(event.get("winlog"), dict) or isinstance(event.get("event"), dict):
        out = dict(event)
        winlog = event.get("winlog") or {}
        ev = event.get("event") or {}
        ed = winlog.get("event_data") or {}
        if isinstance(ed, dict):
            for k, v in ed.items():
                out.setdefault(k, v)

        eid = winlog.get("event_id") or ev.get("code") or out.get("EventID")
        if eid is not None:
            out["EventID"] = str(eid)
        channel = winlog.get("channel") or out.get("Channel") or ""
        if channel:
            out["Channel"] = str(channel)
        provider = winlog.get("provider_name") or out.get("ProviderName") or ""
        if provider:
            out["ProviderName"] = str(provider)

        comp = (
            winlog.get("computer_name")
            or _nested_get(event, "host", "hostname")
            or _nested_get(event, "host", "name")
            or out.get("Hostname")
            or out.get("Computer")
        )
        if comp:
            out["Computer"] = str(comp)
            out["Hostname"] = str(comp)

        # Common ECS -> Sigma Windows field aliases
        ecs_map = {
            "Image": (("process", "executable"),),
            "CommandLine": (("process", "command_line"),),
            "OriginalFileName": (("process", "pe", "original_file_name"),),
            "ParentImage": (("process", "parent", "executable"),),
            "ParentCommandLine": (("process", "parent", "command_line"),),
            "CurrentDirectory": (("process", "working_directory"),),
            "User": (("user", "name"),),
            "TargetFilename": (("file", "path"),),
            "DestinationIp": (("destination", "ip"),),
            "DestinationPort": (("destination", "port"),),
            "SourceIp": (("source", "ip"),),
            "SourcePort": (("source", "port"),),
            "QueryName": (("dns", "question", "name"),),
        }
        for target, paths in ecs_map.items():
            if not out.get(target):
                for p in paths:
                    val = _nested_get(event, *p)
                    if val is not None and val != "":
                        out[target] = val
                        break

        os_fam = str(_nested_get(event, "host", "os", "family") or _nested_get(event, "host", "os", "platform") or "").lower()
        if os_fam in ("linux", "debian", "ubuntu", "redhat", "centos") or "linux" in str(channel).lower():
            out["_os"] = "linux"
            out["_product"] = "linux"
        else:
            out["_os"] = "windows"
            out["_product"] = "windows"
        out["_source"] = "ecs"
        return out

    # 3. Flat Windows NXLog / Sysmon JSON (e.g., APT29 Day 1/2, LSASS, Log4Shell)
    if "EventID" in event or "Channel" in event or "SourceName" in event or "ProcessName" in event or "NewProcessName" in event:
        out = dict(event)
        channel = str(out.get("Channel") or "")
        # Security 4688 field aliases -> Sigma process_creation fields
        if str(out.get("EventID") or "") == "4688":
            if out.get("NewProcessName") and not out.get("Image"):
                out["Image"] = out["NewProcessName"]
            if out.get("ParentProcessName") and not out.get("ParentImage"):
                out["ParentImage"] = out["ParentProcessName"]
        if "linux" in channel.lower():
            out["_os"] = "linux"
            out["_product"] = "linux"
        else:
            out["_os"] = "windows"
            out["_product"] = "windows"
        out["_source"] = "nxlog"
        return out

    # 3b. Cloud (AWS CloudTrail / Azure / Entra ID / Okta) & Web/Proxy/Agentic telemetry
    if any(k in event for k in ("eventSource", "eventName", "awsRegion")) or str(event.get("_product") or "").lower() == "aws":
        out = dict(event)
        out["_os"] = "cloud"
        out["_product"] = "aws"
        out.setdefault("_service", "cloudtrail")
        out.setdefault("_source", "aws_cloudtrail")
        if out.get("sourceIPAddress") and not out.get("SourceIp"):
            out["SourceIp"] = str(out["sourceIPAddress"])
        uid = out.get("userIdentity")
        if isinstance(uid, dict):
            u = uid.get("userName") or uid.get("principalId") or uid.get("arn") or ""
            if u and not out.get("User"):
                out["User"] = str(u)
            if uid.get("type") and not out.get("userIdentity.type"):
                out["userIdentity.type"] = str(uid["type"])
        return out

    if any(k in event for k in ("resourceId", "operationName", "tenantId", "callerIpAddress")) or str(event.get("_product") or "").lower() == "azure":
        out = dict(event)
        props = out.get("properties")
        if isinstance(props, dict):
            for pk, pv in props.items():
                if not isinstance(pv, (dict, list)):
                    out.setdefault(pk, pv)
        cat_l = str(out.get("category") or "").lower()
        out["_os"] = "cloud"
        out["_product"] = "azure"
        if not out.get("_service"):
            if "signin" in cat_l:
                out["_service"] = "signinlogs"
            elif "audit" in cat_l:
                out["_service"] = "auditlogs"
            elif "keyvault" in str(out.get("resourceId") or "").lower():
                out["_service"] = "keyvault"
            elif "storage" in str(out.get("resourceId") or "").lower():
                out["_service"] = "storage"
            else:
                out["_service"] = "activitylogs"
        if "http" in cat_l or "cs-uri-stem" in out or "CsUriStem" in out:
            out.setdefault("_category", "webserver")
            if out.get("CsUriStem") and not out.get("cs-uri-stem"):
                out["cs-uri-stem"] = str(out["CsUriStem"])
            if out.get("UserAgent") and not out.get("c-useragent"):
                out["c-useragent"] = str(out["UserAgent"])
            if out.get("CIp") and not out.get("SourceIp"):
                out["SourceIp"] = str(out["CIp"])
        out.setdefault("_source", f"azure_{out['_service']}")
        return out

    if str(event.get("_product") or "").lower() == "okta" or ("actor" in event and "outcome" in event and "eventType" in event):
        out = dict(event)
        out["_os"] = "cloud"
        out["_product"] = "okta"
        out.setdefault("_service", "okta")
        out.setdefault("_source", "okta")
        return out

    if any(k in event for k in ("cs-uri-stem", "cs-method", "c-useragent", "c-uri", "cs-host", "sc-status")):
        out = dict(event)
        is_proxy = ("c-uri" in out or str(out.get("_category") or "").lower() == "proxy") and "cs-uri-stem" not in out
        out["_os"] = "network"
        out.setdefault("_product", "proxy" if is_proxy else "web")
        out.setdefault("_category", "proxy" if is_proxy else "webserver")
        out.setdefault("_source", "proxy" if is_proxy else "webserver")
        if out.get("c-useragent") and not out.get("userAgent"):
            out["userAgent"] = str(out["c-useragent"])
        return out

    # 3c. Flat Sigma-style process/file/dns/registry fixtures (no Channel/EventID)
    if any(k in event for k in ("CommandLine", "Image", "TargetFilename", "QueryName", "TargetObject")):
        out = dict(event)
        if "QueryName" in out:
            out.setdefault("_category", "dns_query")
            out.setdefault("EventID", "22")
        elif "TargetFilename" in out:
            out.setdefault("_category", "file_event")
            out.setdefault("EventID", "11")
        elif "TargetObject" in out:
            out.setdefault("_category", "registry_set")
            out.setdefault("EventID", "13")
        else:
            out.setdefault("_category", "process_creation")
            out.setdefault("EventID", "1")
        img = str(out.get("Image") or out.get("TargetFilename") or "")
        if img.startswith("/"):
            out.setdefault("_os", "linux")
            out.setdefault("_product", "linux")
        else:
            out.setdefault("_os", "windows")
            out.setdefault("_product", "windows")
        out.setdefault("_source", "sigma_fixture")
        return out

    # 4. Generic / unknown
    out = dict(event)
    out.setdefault("_os", "unknown")
    out.setdefault("_product", "unknown")
    out.setdefault("_source", "json")
    return out


def parse_text_line(
    line: str,
    *,
    correlator: AuditdCorrelator | None = None,
    host: str = "linux-host",
) -> dict[str, Any] | None:
    """Auto-detect and parse a single raw text line (Sysmon XML or auditd)."""
    s = line.strip()
    if not s:
        return None
    if s.startswith("<Event"):
        return parse_sysmon_xml_line(s)
    if s.startswith("type="):
        rec = parse_auditd_line(s, host=host)
        if rec is not None and correlator is not None:
            correlator.enrich(rec)
        return rec
    return None


def iter_normalized_lines(lines: Iterator[str], *, host: str = "linux-host") -> Iterator[dict[str, Any]]:
    """Stream raw text lines (XML or auditd) into correlated normalized dicts."""
    correlator = AuditdCorrelator()
    for line in lines:
        rec = parse_text_line(line, correlator=correlator, host=host)
        if rec is not None:
            yield rec


# ---------------------------------------------------------------------------
# Fast dispatch key extraction for SigmaEngine
# ---------------------------------------------------------------------------
def dispatch_buckets(event: dict[str, Any]) -> tuple[list[tuple[str, str]], str]:
    """Return `(buckets, subkey)` for an already-normalized event.

    Each bucket is `(product, key)` matching `SigmaEngine`'s compiled index:
      - `("windows", "cat:process_creation")`
      - `("windows", "svc:security")`
      - `("linux", "cat:process_creation")`
      - `("linux", "svc:auditd")`
      - `("zeek", "svc:http")`
    `subkey` is the lowercased `EventID` (or auditd `type`) for O(1) sub-bucketing.
    """
    product = str(event.get("_product") or "unknown").lower()
    eid = str(event.get("EventID") if event.get("EventID") is not None else "").strip()
    subkey = eid.lower()

    if product == "linux":
        svc = str(event.get("_service") or "").lower()
        if svc == "auditd":
            rec_type = str(event.get("type") or "").strip().lower()
            return [("linux", "svc:auditd"), ("any", "svc:auditd")], rec_type
        cats = SYSMON_EID_TO_CATEGORIES.get(eid)
        buckets: list[tuple[str, str]] = []
        if cats:
            for c in cats:
                buckets.append(("linux", f"cat:{c}"))
                buckets.append(("any", f"cat:{c}"))
        cat_hint = str(event.get("_category") or "").lower()
        if cat_hint and ("any", f"cat:{cat_hint}") not in buckets:
            buckets.append(("linux", f"cat:{cat_hint}"))
            buckets.append(("any", f"cat:{cat_hint}"))
        if svc:
            buckets.append(("linux", f"svc:{svc}"))
        return buckets, subkey

    if product == "email":
        return [("email", "cat:inbound"), ("email", "svc:inbound")], ""

    if product in ("aws", "azure", "okta", "web", "proxy"):
        buckets = []
        svc = str(event.get("_service") or "").lower()
        cat_hint = str(event.get("_category") or "").lower()
        if svc:
            buckets.append((product, f"svc:{svc}"))
            buckets.append(("any", f"svc:{svc}"))
        if cat_hint:
            buckets.append((product, f"cat:{cat_hint}"))
            buckets.append(("any", f"cat:{cat_hint}"))
        if product in ("web", "proxy"):
            for c in ("webserver", "proxy"):
                if ("any", f"cat:{c}") not in buckets:
                    buckets.append(("any", f"cat:{c}"))
        return buckets, ""

    if product == "zeek":
        svc = str(event.get("_service") or "").lower()
        if svc:
            return [("zeek", f"svc:{svc}")], ""
        return [], ""

    if product == "windows":
        channel = str(event.get("Channel") or "").lower()
        buckets = []
        if "sysmon" in channel:
            cats = SYSMON_EID_TO_CATEGORIES.get(eid)
            if cats:
                for c in cats:
                    buckets.append(("windows", f"cat:{c}"))
                    buckets.append(("any", f"cat:{c}"))
            buckets.append(("windows", "svc:sysmon"))
        elif channel == "security":
            buckets.append(("windows", "svc:security"))
            if eid == "4688":
                buckets.append(("windows", "cat:process_creation"))
                buckets.append(("any", "cat:process_creation"))
        elif channel == "system":
            buckets.append(("windows", "svc:system"))
        elif channel == "application":
            buckets.append(("windows", "svc:application"))
        elif "powershell" in channel:
            if "windows powershell" in channel:
                buckets.append(("windows", "svc:powershell-classic"))
                if eid == "400":
                    buckets.append(("windows", "cat:ps_classic_start"))
                elif eid == "800":
                    buckets.append(("windows", "cat:ps_classic_provider_start"))
            else:
                buckets.append(("windows", "svc:powershell"))
                if eid == "4103":
                    buckets.append(("windows", "cat:ps_module"))
                elif eid == "4104":
                    buckets.append(("windows", "cat:ps_script"))
        elif "windows defender" in channel:
            buckets.append(("windows", "svc:windefend"))
        elif "taskscheduler" in channel:
            buckets.append(("windows", "svc:taskscheduler"))
        elif "wmi-activity" in channel:
            buckets.append(("windows", "svc:wmi"))
        elif "codeintegrity" in channel:
            buckets.append(("windows", "svc:codeintegrity-operational"))
        elif "bits-client" in channel:
            buckets.append(("windows", "svc:bits-client"))
        elif "dns-client" in channel or "dns server" in channel:
            buckets.append(("windows", "svc:dns-server"))
        elif "firewall" in channel:
            buckets.append(("windows", "svc:firewall-as"))
        elif "driverframeworks" in channel:
            buckets.append(("windows", "svc:driver-framework"))
        elif "terminalservices" in channel:
            buckets.append(("windows", "svc:terminalservices-localsessionmanager"))
        elif "ntlm" in channel:
            buckets.append(("windows", "svc:ntlm"))
        elif "ldap" in channel:
            buckets.append(("windows", "svc:ldap"))
        elif not channel:
            # Fallback when only EventID is present
            if eid == "4688":
                buckets.append(("windows", "cat:process_creation"))
                buckets.append(("any", "cat:process_creation"))
            elif eid in SYSMON_EID_TO_CATEGORIES:
                for c in SYSMON_EID_TO_CATEGORIES[eid]:
                    buckets.append(("windows", f"cat:{c}"))
                    buckets.append(("any", f"cat:{c}"))
        cat_hint = str(event.get("_category") or "").lower()
        if cat_hint and ("any", f"cat:{cat_hint}") not in buckets:
            buckets.append(("windows", f"cat:{cat_hint}"))
            buckets.append(("any", f"cat:{cat_hint}"))
        return buckets, subkey

    return [], subkey
