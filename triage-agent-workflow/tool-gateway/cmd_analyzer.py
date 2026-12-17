"""Deterministic, pure-Python command-line analyzer (no shell/subprocess execution)."""

from __future__ import annotations

import base64
import re
from typing import Any

LOLBINS = {
    "powershell.exe": ("T1059.001", "PowerShell execution"),
    "pwsh.exe": ("T1059.001", "PowerShell Core execution"),
    "cmd.exe": ("T1059.003", "Windows Command Shell"),
    "wscript.exe": ("T1059.005", "Windows Script Host"),
    "cscript.exe": ("T1059.005", "Windows Console Script Host"),
    "mshta.exe": ("T1218.005", "HTML Application proxy execution"),
    "rundll32.exe": ("T1218.011", "Rundll32 proxy execution"),
    "regsvr32.exe": ("T1218.010", "Regsvr32 proxy execution"),
    "certutil.exe": ("T1140", "Certutil decode/download"),
    "bitsadmin.exe": ("T1197", "BITSJobs download"),
    "msiexec.exe": ("T1218.007", "Msiexec execution"),
    "schtasks.exe": ("T1053.005", "Scheduled task manipulation"),
    "wmic.exe": ("T1047", "WMI execution"),
    "curl.exe": ("T1105", "Ingress tool transfer"),
    "nltest.exe": ("T1482", "Domain trust discovery"),
    "whoami.exe": ("T1033", "System owner/user discovery"),
    "net.exe": ("T1087", "Account/network discovery"),
    "net1.exe": ("T1087", "Account/network discovery"),
}

SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str], int, str]] = [
    ("encoded_command_flag", re.compile(r"(?:^|\s)-(?:e|en|enc|enco|encod|encode|encodedcommand)\s+", re.I), 30, "T1027"),
    ("hidden_window", re.compile(r"(?:^|\s)-(?:w|win|windowstyle)\s+(?:hidden|1)\b", re.I), 18, "T1564.003"),
    ("execution_policy_bypass", re.compile(r"-(?:ep|exec|executionpolicy)\s+(?:bypass|unrestricted)\b", re.I), 18, "T1059.001"),
    ("noprofile_noninteractive", re.compile(r"(?:^|\s)-(?:nop|noprofile|noni|noninteractive)\b", re.I), 10, "T1059.001"),
    ("download_cradle", re.compile(r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr|webclient|start-bitstransfer|urlcache)\b", re.I), 30, "T1105"),
    ("invoke_expression", re.compile(r"\b(?:invoke-expression|iex)\b", re.I), 25, "T1059.001"),
    ("from_base64", re.compile(r"frombase64string", re.I), 22, "T1140"),
    ("amsi_or_etw_bypass", re.compile(r"\b(?:amsiutils|amsiinitfailed|amsicontext|etweventwrite)\b", re.I), 40, "T1562.001"),
    ("credential_access_keyword", re.compile(r"\b(?:mimikatz|sekurlsa|lsass|comsvcs\.dll|minidump|ntds\.dit)\b", re.I), 45, "T1003"),
    ("discovery_commands", re.compile(r"\b(?:whoami\s+/all|nltest\s+/dclist|net\s+user|net\s+group|systeminfo|ipconfig\s+/all)\b", re.I), 15, "T1082"),
    ("public_or_temp_payload", re.compile(r"(?:\\users\\public\\|\\appdata\\local\\temp\\|\\windows\\temp\\)", re.I), 14, "T1059"),
    ("dll_entrypoint_call", re.compile(r"rundll32(?:\.exe)?\s+.+\.dll\s*,\s*\S+", re.I), 22, "T1218.011"),
]

OFFICE_PARENTS = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "onenote.exe"}
SCRIPT_PARENTS = {"wscript.exe", "cscript.exe", "mshta.exe"}
B64_TOKEN_RE = re.compile(r"(?:^|\s)-(?:e|en|enc|enco|encod|encode|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{8,4096})['\"]?", re.I)
URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"'`\)\]]+")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"(?i)\bhttps?://([a-z0-9.-]+\.[a-z]{2,})")


def _basename(value: str | None) -> str:
    if not value:
        return ""
    return str(value).replace("\\", "/").rsplit("/", 1)[-1].strip().strip('"').lower()


def _defang(value: str) -> str:
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def _try_decode_base64(token: str) -> dict[str, Any] | None:
    padded = token.strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if not raw:
        return None
    # Try UTF-16LE first (standard PowerShell -EncodedCommand encoding)
    for encoding in ("utf-16le", "utf-8"):
        try:
            decoded = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        cleaned = "".join(ch if (ch.isprintable() or ch in "\r\n\t") else "" for ch in decoded).strip()
        if cleaned and len(cleaned) >= max(2, len(decoded.strip()) * 0.6):
            return {"encoding": encoding, "encoded_preview": token[:64], "decoded": cleaned[:2000]}
    return None


def analyze_commandline(
    command_line: str = "",
    process_name: str = "",
    parent_process: str = "",
) -> dict[str, Any]:
    cmd = str(command_line or "").replace("\x00", "")[:8192]
    proc = _basename(process_name)
    parent = _basename(parent_process)

    score = 0
    indicators: list[dict[str, Any]] = []
    mitre: list[str] = []
    lolbins: list[str] = []
    decoded_strings: list[dict[str, Any]] = []

    def add_mitre(tech: str) -> None:
        if tech and tech not in mitre:
            mitre.append(tech)

    for candidate in (proc, parent):
        if candidate in LOLBINS and candidate not in lolbins:
            lolbins.append(candidate)
            add_mitre(LOLBINS[candidate][0])

    if parent in OFFICE_PARENTS and proc in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}:
        score += 35
        indicators.append({"rule": "office_spawns_shell_or_script", "weight": 35, "detail": f"{parent} -> {proc}"})
        add_mitre("T1566.001")
    elif parent in SCRIPT_PARENTS and proc in {"powershell.exe", "pwsh.exe", "cmd.exe"}:
        score += 30
        indicators.append({"rule": "script_host_spawns_shell", "weight": 30, "detail": f"{parent} -> {proc}"})
        add_mitre("T1059.005")
    elif proc == "svchost.exe" and parent and parent != "services.exe":
        score += 30
        indicators.append({"rule": "svchost_unusual_parent", "weight": 30, "detail": f"{parent} -> svchost.exe"})
        add_mitre("T1055")

    # Decode PowerShell -EncodedCommand payloads
    for match in B64_TOKEN_RE.finditer(cmd):
        dec = _try_decode_base64(match.group(1))
        if dec:
            decoded_strings.append(dec)

    # Tick-mark obfuscation heuristic
    tick_count = cmd.count("`")
    if tick_count >= 4:
        score += 20
        indicators.append({"rule": "backtick_obfuscation", "weight": 20, "detail": f"{tick_count} backticks detected"})
        add_mitre("T1027")

    combined_text = cmd + ("\n" + "\n".join(d["decoded"] for d in decoded_strings) if decoded_strings else "")
    for name, pattern, weight, tech in SUSPICIOUS_PATTERNS:
        m = pattern.search(combined_text)
        if m:
            score += weight
            indicators.append({"rule": name, "weight": weight, "match": m.group(0)[:80]})
            add_mitre(tech)

    # Check LOLBins referenced inside decoded/command text
    lower_combined = combined_text.lower()
    for bin_name, (tech, _desc) in LOLBINS.items():
        if bin_name in lower_combined and bin_name not in lolbins:
            lolbins.append(bin_name)
            add_mitre(tech)

    # Extract IOCs (raw for PhishTool handoff + defanged for display)
    urls = list(dict.fromkeys(URL_RE.findall(combined_text)))[:25]
    ips = list(dict.fromkeys(IP_RE.findall(combined_text)))[:25]
    domains = list(dict.fromkeys(d.lower() for d in DOMAIN_RE.findall(combined_text)))[:25]

    score = min(100, score)
    severity = "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else ("LOW" if score >= 10 else "CLEAN"))

    return {
        "status": "ok",
        "commands_executed": [],
        "process_name": proc,
        "parent_process": parent,
        "risk_score": score,
        "severity": severity,
        "lolbins": lolbins,
        "indicators": indicators,
        "mitre_hints": mitre,
        "decoded_strings": decoded_strings,
        "extracted_iocs": {
            "urls": urls,
            "ips": ips,
            "domains": domains,
            "defanged_urls": [_defang(u) for u in urls],
            "defanged_ips": [_defang(i) for i in ips],
            "defanged_domains": [_defang(d) for d in domains],
        },
        "has_network_iocs": bool(urls or ips or domains),
    }
