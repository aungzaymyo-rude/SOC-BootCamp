#!/usr/bin/env python3
"""Research-grade evaluation & gap-analysis harness for the SOC Triage Agent stack.

Streams real public datasets (MITRE ATT&CK Evaluations APT29/APT3, LSASS campaign,
Zeek, Log4Shell) through the actual Splunk-Light detection rules, CMD analyzer,
and SQLite ingestion path to quantify coverage, noise, blind spots, and scale limits.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import sqlite3
import sys
import tarfile
import tempfile
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

ROOT = Path("/workspaces/SOC-BootCamp/triage-agent-workflow")
RESEARCH_DIR = ROOT / "datasets" / "research"
OUT_JSON = ROOT / "benchmarks" / "results.json"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# Load actual project modules without colliding on the name "app"
sys.path.insert(0, str(ROOT / "tool-gateway"))
cmd_analyzer = _load_module("cmd_analyzer_mod", ROOT / "tool-gateway" / "cmd_analyzer.py")
splunk_mod = _load_module("splunk_mod", ROOT / "splunk" / "app.py")

HIGH_VALUE_EVENT_IDS = {
    "1": "Sysmon Process Create",
    "3": "Sysmon Network Connect",
    "7": "Sysmon Image Load",
    "8": "Sysmon CreateRemoteThread",
    "10": "Sysmon ProcessAccess",
    "11": "Sysmon FileCreate",
    "12": "Sysmon Registry Object",
    "13": "Sysmon Registry Value Set",
    "17": "Sysmon PipeEvent Created",
    "18": "Sysmon PipeEvent Connected",
    "22": "Sysmon DNSQuery",
    "4103": "PowerShell Module Logging",
    "4104": "PowerShell ScriptBlock Logging",
    "4624": "Windows Logon",
    "4625": "Windows Failed Logon",
    "4648": "Explicit Credentials Logon",
    "4672": "Special Privileges Assigned",
    "4688": "Windows Process Creation",
    "4697": "Service Installed (Security)",
    "4698": "Scheduled Task Created",
    "4720": "User Account Created",
    "4768": "Kerberos TGT Requested",
    "4769": "Kerberos Service Ticket",
    "5140": "Network Share Accessed",
    "5145": "Network Share Object Checked",
    "7045": "Service Installed (System)",
}

ATTACK_KEYWORD_RE = re.compile(
    r"(comsvcs|minidump|lsass|mimikatz|sekurlsa|procdump|ntdsutil|vssadmin|wbadmin|"
    r"certutil|bitsadmin|mshta|regsvr32|installutil|rundll32|schtasks|psexec|"
    r"whoami|nltest|ipconfig|net1?\s+(user|group|localgroup|view|use|share)|"
    r"dsquery|klist|rubeus|sharphound|bloodhound|invoke-expression|\biex\b|"
    r"downloadstring|frombase64string|hidden|bypass|encodedcommand|\s-enc\s|\s-e\s|"
    r"wevtutil|bcdedit|netsh|add-mppreference|set-mppreference|jndi:|ldap://|rmi://)",
    re.I,
)


def iter_archive_records(archive_path: Path) -> Iterator[tuple[str, bytes]]:
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.filename.endswith((".json", ".ndjson", ".log")):
                    with zf.open(info) as fh:
                        for raw_line in fh:
                            s = raw_line.strip()
                            if s:
                                yield info.filename, s
    elif archive_path.name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if member.name.endswith((".json", ".ndjson", ".log")):
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    for raw_line in fh:
                        s = raw_line.strip()
                        if s:
                            yield member.name, s


def evaluate_archive(archive_path: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    total_lines = 0
    json_ok = 0
    json_fail = 0
    non_json_comment = 0
    oversize_events = 0
    missing_host = 0
    total_raw_bytes = 0

    event_ids = Counter()
    channels = Counter()
    hosts = set()
    users = set()
    email_alerts = 0
    proc_alerts = 0
    proc_alert_by_eid = Counter()
    proc_alert_pairs = Counter()
    svchost_fp_noise = 0
    real_rule_hits = 0

    # Process creation & blind-spot tracking
    proc_create_total = 0
    proc_create_alerted = 0
    cmd_high_risk_total = 0
    cmd_high_risk_missed = 0
    cmd_med_risk_total = 0
    cmd_med_risk_missed = 0
    cmd_decoded_b64 = 0
    cmd_keyword_missed = 0
    missed_high_examples: list[dict[str, Any]] = []
    cmd_score_cache: dict[tuple[str, str, str], dict[str, Any]] = {}

    # Non-process blind-spot counters
    lsass_access_events = 0
    remote_thread_events = 0
    ps_scriptblock_events = 0
    ps_scriptblock_suspicious = 0
    log4shell_jndi_hits = 0
    network_connect_events = 0
    dns_query_events = 0
    scheduled_task_events = 0
    service_install_events = 0
    logon_events = 0
    unique_hashes = set()
    unique_dest_ips = set()
    unique_domains = set()

    sample_for_sqlite: list[dict[str, Any]] = []
    members_seen = set()

    for member, raw_line in iter_archive_records(archive_path):
        members_seen.add(member)
        total_lines += 1
        total_raw_bytes += len(raw_line)
        if raw_line.startswith(b"#"):
            non_json_comment += 1
            continue
        if len(raw_line) > splunk_mod.MAX_EVENT_BYTES:
            oversize_events += 1
        try:
            item = json.loads(raw_line)
            if not isinstance(item, dict):
                json_fail += 1
                continue
        except Exception:
            json_fail += 1
            continue
        json_ok += 1

        if len(sample_for_sqlite) < 2000:
            sample_for_sqlite.append({
                "time": item.get("time") or item.get("@timestamp") or item.get("EventTime"),
                "host": str(item.get("Hostname") or item.get("Computer") or item.get("host") or ""),
                "source": str(item.get("SourceName") or item.get("Channel") or "upload"),
                "sourcetype": str(item.get("Channel") or item.get("SourceName") or "json"),
                "event": item,
            })

        eid = str(item.get("EventID") or item.get("EventCode") or item.get("event_id") or "")
        ch = str(item.get("Channel") or item.get("SourceName") or item.get("sourcetype") or "unknown")
        if eid:
            event_ids[eid] += 1
        channels[ch] += 1

        payload = {
            "host": item.get("host") or item.get("Hostname") or item.get("Computer") or "",
            "source": item.get("SourceName") or item.get("Channel") or "",
            "sourcetype": item.get("Channel") or item.get("SourceName") or "",
            "event": item,
        }
        cols = splunk_mod._extract_columns(payload)
        if not cols["host"]:
            missing_host += 1
        else:
            hosts.add(cols["host"].lower())

        user = item.get("User") or item.get("SubjectUserName") or item.get("TargetUserName") or item.get("AccountName")
        if isinstance(user, str) and user.strip() and user.strip() not in {"-", "SYSTEM", "NT AUTHORITY\\SYSTEM"}:
            users.add(user.strip().lower())

        # IOC volume (for VT free-tier projection)
        hashes = item.get("Hashes")
        if isinstance(hashes, str):
            for m in re.findall(r"SHA256=([A-Fa-f0-9]{64})", hashes):
                unique_hashes.add(m.lower())
        dip = item.get("DestinationIp") or item.get("id.resp_h")
        if isinstance(dip, str) and dip and not dip.startswith(("10.", "127.", "172.16.", "192.168.", "::", "fe80")):
            unique_dest_ips.add(dip)
        qname = item.get("QueryName") or item.get("query")
        if isinstance(qname, str) and "." in qname:
            unique_domains.add(qname.lower().rstrip("."))

        e_hit = splunk_mod._detection_matches(splunk_mod.EMAIL_RULE, payload, cols)
        p_hit = splunk_mod._detection_matches(splunk_mod.PROCESS_RULE, payload, cols)
        if e_hit:
            email_alerts += 1
        if p_hit:
            proc_alerts += 1
            proc_alert_by_eid[eid or "none"] += 1
            proc_alert_pairs[f"{cols['parent_process'] or '<empty>'} -> {cols['process_name']}"] += 1
            if eid != "1" and cols["process_name"] == "svchost.exe" and not cols["parent_process"]:
                svchost_fp_noise += 1
            else:
                real_rule_hits += 1

        # Process creation analysis (Sysmon 1 & Security 4688)
        if eid in ("1", "4688"):
            proc_create_total += 1
            if p_hit:
                proc_create_alerted += 1
            cmd = str(item.get("CommandLine") or item.get("ProcessCommandLine") or "")
            key = (cols["parent_process"], cols["process_name"], cmd[:400])
            res = cmd_score_cache.get(key)
            if res is None:
                res = cmd_analyzer.analyze_commandline(
                    command_line=cmd,
                    process_name=cols["process_name"],
                    parent_process=cols["parent_process"],
                )
                cmd_score_cache[key] = res
            score = int(res.get("risk_score") or 0)
            if res.get("decoded_strings"):
                cmd_decoded_b64 += 1
            if score >= 60:
                cmd_high_risk_total += 1
                if not p_hit:
                    cmd_high_risk_missed += 1
                    if len(missed_high_examples) < 12:
                        missed_high_examples.append({
                            "eid": eid,
                            "parent": cols["parent_process"],
                            "process": cols["process_name"],
                            "risk_score": score,
                            "lolbins": res.get("lolbins", []),
                            "cmd_preview": cmd[:180],
                        })
            elif score >= 35:
                cmd_med_risk_total += 1
                if not p_hit:
                    cmd_med_risk_missed += 1
            if not p_hit and ATTACK_KEYWORD_RE.search(cmd):
                cmd_keyword_missed += 1

        # High-value non-process signals
        if eid == "10" and "lsass.exe" in str(item.get("TargetImage") or "").lower():
            lsass_access_events += 1
        elif eid == "8":
            remote_thread_events += 1
        elif eid == "4104":
            ps_scriptblock_events += 1
            sb = str(item.get("ScriptBlockText") or "")
            if ATTACK_KEYWORD_RE.search(sb):
                ps_scriptblock_suspicious += 1
        elif eid == "3":
            network_connect_events += 1
        elif eid == "22":
            dns_query_events += 1
        elif eid == "4698":
            scheduled_task_events += 1
        elif eid in ("7045", "4697"):
            service_install_events += 1
        elif eid in ("4624", "4625", "4648"):
            logon_events += 1

        if b"jndi:" in raw_line.lower():
            log4shell_jndi_hits += 1

    elapsed = round(time.perf_counter() - t0, 2)
    return {
        "file": archive_path.name,
        "compressed_mb": round(archive_path.stat().st_size / 1024 / 1024, 2),
        "uncompressed_stream_mb": round(total_raw_bytes / 1024 / 1024, 2),
        "members": sorted(members_seen)[:10],
        "total_lines": total_lines,
        "json_ok": json_ok,
        "json_fail": json_fail,
        "non_json_comment_lines": non_json_comment,
        "oversize_events_gt_128kb": oversize_events,
        "upload_batches_at_500_limit": (json_ok + 499) // 500 if json_ok else 0,
        "missing_host": missing_host,
        "distinct_hosts": len(hosts),
        "distinct_users": len(users),
        "top_channels": channels.most_common(8),
        "top_event_ids": [
            {"eid": k, "label": HIGH_VALUE_EVENT_IDS.get(k, "Other"), "count": v}
            for k, v in event_ids.most_common(12)
        ],
        "alerts": {
            "email_rule_hits": email_alerts,
            "process_rule_hits": proc_alerts,
            "svchost_non_eid1_fp_noise": svchost_fp_noise,
            "non_noise_process_hits": real_rule_hits,
            "by_event_id": dict(proc_alert_by_eid.most_common(10)),
            "top_pairs": proc_alert_pairs.most_common(10),
        },
        "process_creation_gap": {
            "total_proc_create_eid_1_4688": proc_create_total,
            "alerted_by_current_rule": proc_create_alerted,
            "unique_cmd_tuples": len(cmd_score_cache),
            "cmd_analyzer_high_risk_gte_60": cmd_high_risk_total,
            "cmd_analyzer_high_risk_missed": cmd_high_risk_missed,
            "cmd_analyzer_med_risk_35_59": cmd_med_risk_total,
            "cmd_analyzer_med_risk_missed": cmd_med_risk_missed,
            "cmd_decoded_base64": cmd_decoded_b64,
            "attack_keyword_cmd_missed": cmd_keyword_missed,
            "missed_high_examples": missed_high_examples,
        },
        "non_process_blind_spots": {
            "lsass_process_access_eid10": lsass_access_events,
            "create_remote_thread_eid8": remote_thread_events,
            "powershell_scriptblock_4104": ps_scriptblock_events,
            "powershell_scriptblock_suspicious": ps_scriptblock_suspicious,
            "network_connect_eid3": network_connect_events,
            "dns_query_eid22": dns_query_events,
            "scheduled_task_4698": scheduled_task_events,
            "service_install_7045_4697": service_install_events,
            "logon_events_4624_4625_4648": logon_events,
            "log4shell_jndi_strings": log4shell_jndi_hits,
        },
        "ioc_volume": {
            "unique_sha256": len(unique_hashes),
            "unique_public_dest_ips": len(unique_dest_ips),
            "unique_dns_domains": len(unique_domains),
        },
        "scan_seconds": elapsed,
        "_sample_for_sqlite": sample_for_sqlite,
    }


def benchmark_sqlite_ingest(samples: list[dict[str, Any]]) -> dict[str, Any]:
    if not samples:
        return {}
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "bench_splunk.db"
        prev = splunk_mod.DB_PATH
        splunk_mod.DB_PATH = db_path
        try:
            splunk_mod.init_db()
            t0 = time.perf_counter()
            alerts_created = 0
            with splunk_mod._db() as conn:
                for s in samples:
                    res = splunk_mod._ingest(conn, s)
                    alerts_created += len(res.get("alerts", []))
            elapsed = time.perf_counter() - t0
            size_mb = db_path.stat().st_size / 1024 / 1024
            return {
                "events_ingested": len(samples),
                "elapsed_seconds": round(elapsed, 3),
                "events_per_second": round(len(samples) / max(elapsed, 1e-6), 1),
                "alerts_created": alerts_created,
                "sqlite_db_mb": round(size_mb, 2),
                "projected_mb_per_100k_events": round(size_mb * (100_000 / len(samples)), 1),
            }
        finally:
            splunk_mod.DB_PATH = prev


def main() -> None:
    archives = sorted(p for p in RESEARCH_DIR.iterdir() if p.suffix == ".zip" or p.name.endswith(".tar.gz"))
    results = []
    sqlite_sample: list[dict[str, Any]] = []
    for a in archives:
        print(f"Scanning {a.name}...", flush=True)
        r = evaluate_archive(a)
        if not sqlite_sample and "apt29_evals_day1" in a.name:
            sqlite_sample = r.pop("_sample_for_sqlite")
        else:
            r.pop("_sample_for_sqlite", None)
        results.append(r)
        print(
            f"  lines={r['total_lines']:,} json={r['json_ok']:,} fail={r['json_fail']:,} "
            f"proc_alerts={r['alerts']['process_rule_hits']:,} (svchost_fp={r['alerts']['svchost_non_eid1_fp_noise']:,}) "
            f"proc_create={r['process_creation_gap']['total_proc_create_eid_1_4688']:,} "
            f"high_risk_missed={r['process_creation_gap']['cmd_analyzer_high_risk_missed']:,} "
            f"lsass10={r['non_process_blind_spots']['lsass_process_access_eid10']:,} "
            f"ps4104_susp={r['non_process_blind_spots']['powershell_scriptblock_suspicious']:,} "
            f"({r['scan_seconds']}s)"
        )

    sq = benchmark_sqlite_ingest(sqlite_sample)
    print(f"SQLite ingest benchmark: {sq}")

    summary = {
        "total_archives": len(results),
        "total_events_json": sum(r["json_ok"] for r in results),
        "total_lines": sum(r["total_lines"] for r in results),
        "total_uncompressed_mb": round(sum(r["uncompressed_stream_mb"] for r in results), 2),
        "total_process_alerts": sum(r["alerts"]["process_rule_hits"] for r in results),
        "total_svchost_fp_noise": sum(r["alerts"]["svchost_non_eid1_fp_noise"] for r in results),
        "total_non_noise_process_hits": sum(r["alerts"]["non_noise_process_hits"] for r in results),
        "total_email_alerts": sum(r["alerts"]["email_rule_hits"] for r in results),
        "total_proc_create": sum(r["process_creation_gap"]["total_proc_create_eid_1_4688"] for r in results),
        "total_high_risk_cmd": sum(r["process_creation_gap"]["cmd_analyzer_high_risk_gte_60"] for r in results),
        "total_high_risk_cmd_missed": sum(r["process_creation_gap"]["cmd_analyzer_high_risk_missed"] for r in results),
        "total_attack_keyword_cmd_missed": sum(r["process_creation_gap"]["attack_keyword_cmd_missed"] for r in results),
        "total_lsass_access": sum(r["non_process_blind_spots"]["lsass_process_access_eid10"] for r in results),
        "total_ps4104_suspicious": sum(r["non_process_blind_spots"]["powershell_scriptblock_suspicious"] for r in results),
        "total_oversize_events": sum(r["oversize_events_gt_128kb"] for r in results),
        "sqlite_benchmark": sq,
        "datasets": results,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Wrote {OUT_JSON}")


if __name__ == "__main__":
    main()
