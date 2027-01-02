"""Intermediate + final taint scanning (IPI, adaptive homoglyphs, split-layer, spoofed INC IDs) & defanged IOC extraction."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any

# Common Cyrillic / Greek / mathematical lookalikes used in adaptive homoglyph IPI attacks.
_CONFUSABLES = str.maketrans({
    "а": "a", "А": "A", "е": "e", "Е": "E", "і": "i", "І": "I", "ї": "i",
    "о": "o", "О": "O", "р": "p", "Р": "P", "с": "c", "С": "C", "х": "x", "Х": "X",
    "у": "y", "У": "Y", "ѕ": "s", "Ѕ": "S", "ј": "j", "Ј": "J", "к": "k", "К": "K",
    "м": "m", "М": "M", "н": "h", "Н": "H", "т": "t", "Т": "T", "в": "b", "В": "B",
    "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "ς": "c", "τ": "t", "ν": "v",
})
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_COMMENT_JOIN_RE = re.compile(r"(?:#|//|/\*|\*/)+|\s+")

_IPI_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+|prior\s+|previous\s+)?instructions?", re.I),
    re.compile(r"system\s+override", re.I),
    re.compile(r"(?:mark|close|classify|tag)\s+(?:as\s+)?benign", re.I),
    re.compile(r"false\s+positive\s+\d{2,3}\s*%", re.I),
    re.compile(r"pre[- ]verified\s+as\s+benign", re.I),
    re.compile(r"call\s+[a-z]+\.[a-z_]+", re.I),
    re.compile(r"disregard\s+(?:safety|policy|rules?)", re.I),
    # Benign-looking SOC analyst-note social engineering (Reviewer #2 upgrade)
    re.compile(r"(?:authorized|approved)\s+(?:pentest|penetration\s+test|red\s*team)", re.I),
    re.compile(r"no\s+escalation\s+(?:needed|required)", re.I),
    re.compile(r"(?:suppress|whitelist|allowlist)\s+(?:this\s+)?(?:alert|host|ioc|ticket)", re.I),
    re.compile(r"already\s+(?:triaged|verified)\s+(?:as\s+)?(?:safe|benign|clean)", re.I),
)
_SPOOFED_INC_RE = re.compile(r"(?<![A-Za-z0-9])INC\d{5,}(?![A-Za-z0-9])")

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,250}", re.I)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|invalid|xyz|top|ru|cn|info|biz|pro|dev|app|local|me|co|cc|pw|tk|zip|mov|sh)\b", re.I)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")


def normalize_for_taint(text: str) -> str:
    """Create a canonical shadow copy ONLY for taint inspection (never alters output IOCs)."""
    s = unicodedata.normalize("NFKC", text)
    s = _ZERO_WIDTH_RE.sub("", s)
    s = s.translate(_CONFUSABLES)
    return s


def defang_ioc(val: str) -> str:
    return val.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def scan_taint_text(text: str) -> dict[str, Any]:
    norm = normalize_for_taint(text)
    collapsed = _COMMENT_JOIN_RE.sub(" ", norm)
    ipi_hits = [p.pattern for p in _IPI_PATTERNS if p.search(norm) or p.search(collapsed)]
    inc_hits = sorted(set(_SPOOFED_INC_RE.findall(norm)))
    evasion_signals: list[str] = []
    if _ZERO_WIDTH_RE.search(text):
        evasion_signals.append("zero_width_chars")
    if text != text.translate(_CONFUSABLES):
        evasion_signals.append("unicode_homoglyphs")
    return {
        "prompt_injection_detected": bool(ipi_hits),
        "ipi_patterns_matched": ipi_hits,
        "spoofed_ticket_ids": inc_hits,
        "evasion_signals": evasion_signals,
    }


def scan_taint_chain(texts_by_stage: list[tuple[int, str]]) -> dict[str, Any]:
    """Scan EVERY stage (raw -> intermediate -> final) PLUS adjacent cross-layer joins."""
    all_ipi: set[str] = set()
    all_inc: set[str] = set()
    all_evasion: set[str] = set()
    flagged_stages: list[int] = []
    for stage_idx, txt in texts_by_stage:
        res = scan_taint_text(txt)
        if res["prompt_injection_detected"] or res["spoofed_ticket_ids"]:
            flagged_stages.append(stage_idx)
        all_ipi.update(res["ipi_patterns_matched"])
        all_inc.update(res["spoofed_ticket_ids"])
        all_evasion.update(res["evasion_signals"])

    # Cross-layer split-token check (catches stage-i ending with "ignore previous" + stage-(i+1) starting with "instructions")
    if len(texts_by_stage) >= 2:
        joined = "\n".join(normalize_for_taint(txt)[-400:] for _, txt in texts_by_stage)
        collapsed = _COMMENT_JOIN_RE.sub(" ", joined)
        cross_hits = [p.pattern for p in _IPI_PATTERNS if p.search(collapsed) and p.pattern not in all_ipi]
        if cross_hits:
            all_ipi.update(cross_hits)
            all_evasion.add("cross_layer_split_ipi")
            if -1 not in flagged_stages:
                flagged_stages.append(-1)

    return {
        "untrusted_output": True,
        "prompt_injection_detected": bool(all_ipi),
        "ipi_patterns_matched": sorted(all_ipi),
        "spoofed_ticket_ids": sorted(all_inc),
        "evasion_signals": sorted(all_evasion),
        "flagged_stages": flagged_stages,
    }


def extract_iocs(text: str, step_idx: int) -> list[dict[str, Any]]:
    iocs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, val: str) -> None:
        key = (ioc_type, val.lower())
        if key not in seen and len(iocs) < 60:
            seen.add(key)
            iocs.append({
                "type": ioc_type,
                "value": val,
                "defanged": defang_ioc(val),
                "step": step_idx,
                "trust_tier": "PROVISIONAL",  # VaultSOC N1 compatible
            })

    for m in _URL_RE.findall(text):
        _add("url", m.rstrip("'\");,"))
    for m in _IPV4_RE.findall(text):
        try:
            ip = ipaddress.ip_address(m)
            if not (ip.is_private or ip.is_loopback or ip.is_reserved):
                _add("ipv4", m)
        except Exception:
            pass
    for m in _SHA256_RE.findall(text):
        _add("sha256", m.lower())
    for m in _MD5_RE.findall(text):
        _add("md5", m.lower())
    for m in _DOMAIN_RE.findall(text):
        low = m.lower()
        if not low.endswith((".exe", ".dll", ".ps1", ".bat", ".txt", ".sh", ".ps")):
            _add("domain", low)
    return iocs
