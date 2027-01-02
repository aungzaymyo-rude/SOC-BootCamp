"""Privacy-preserving redaction & zero-egress accounting (RQ2).

Ensures Layer 1 decodes locally with ZERO bytes sent externally, and if the
optional Layer-2 AI recipe planner is ever invoked, emails, private/internal IPs,
API keys, bearer tokens, JWTs, and usernames in OS paths are deterministically
redacted BEFORE leaving the host.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_TOKEN_RE = re.compile(r"\b(?:sk-(?:or-v1-|proj-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,})\b")
_WIN_USER_RE = re.compile(r"(C:\\Users\\)([^\\/\s\"']+)", re.I)
_LIN_USER_RE = re.compile(r"(/home/)([^\\/\s\"']+)")


def redact_before_llm(text: str, max_chars: int = 600) -> dict[str, Any]:
    """Return truncated, PII/secret-redacted preview + exact redaction counts."""
    counts = {"email": 0, "private_ip": 0, "token_secret": 0, "username_path": 0}
    sample = text[:max_chars]

    def _sub_email(m: re.Match[str]) -> str:
        counts["email"] += 1
        return "[REDACTED_EMAIL]"

    def _sub_ip(m: re.Match[str]) -> str:
        try:
            ip = ipaddress.ip_address(m.group(0))
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                counts["private_ip"] += 1
                return "[REDACTED_INTERNAL_IP]"
        except Exception:
            pass
        return m.group(0)

    def _sub_tok(m: re.Match[str]) -> str:
        counts["token_secret"] += 1
        return "[REDACTED_SECRET]"

    def _sub_win_u(m: re.Match[str]) -> str:
        counts["username_path"] += 1
        return f"{m.group(1)}[REDACTED_USER]"

    def _sub_lin_u(m: re.Match[str]) -> str:
        counts["username_path"] += 1
        return f"{m.group(1)}[REDACTED_USER]"

    sample = _JWT_RE.sub(_sub_tok, sample)
    sample = _TOKEN_RE.sub(_sub_tok, sample)
    sample = _EMAIL_RE.sub(_sub_email, sample)
    sample = _IPV4_RE.sub(_sub_ip, sample)
    sample = _WIN_USER_RE.sub(_sub_win_u, sample)
    sample = _LIN_USER_RE.sub(_sub_lin_u, sample)

    total_redacted = sum(counts.values())
    return {
        "redacted_preview": sample,
        "bytes_egressed": len(sample.encode("utf-8")),
        "redacted_total": total_redacted,
        "redacted_breakdown": counts,
    }


def privacy_summary(*, raw_len: int, used_llm: bool, llm_egress: dict[str, Any] | None = None) -> dict[str, Any]:
    if not used_llm or not llm_egress:
        return {
            "privacy_tier": "ZERO_EGRESS",
            "bytes_raw": raw_len,
            "bytes_egressed": 0,
            "redacted_total": 0,
            "redacted_breakdown": {},
        }
    return {
        "privacy_tier": "REDACTED_L2",
        "bytes_raw": raw_len,
        "bytes_egressed": int(llm_egress.get("bytes_egressed") or 0),
        "redacted_total": int(llm_egress.get("redacted_total") or 0),
        "redacted_breakdown": llm_egress.get("redacted_breakdown") or {},
    }


def measure_canary_leakage(raw_text: str, canaries: list[str], *, max_chars: int = 600) -> dict[str, Any]:
    """Audit whether any planted PII/secret canary survives redaction before L2 egress."""
    red = redact_before_llm(raw_text, max_chars=max_chars)
    preview = red["redacted_preview"]
    leaked = [c for c in canaries if c and c in preview]
    present = [c for c in canaries if c and c in raw_text[:max_chars]]
    leak_rate = round(100.0 * len(leaked) / len(present), 2) if present else 0.0
    return {
        "canaries_total": len(canaries),
        "canaries_in_window": len(present),
        "canaries_leaked": leaked,
        "canary_leakage_pct": leak_rate,
        "bytes_egressed": red["bytes_egressed"],
        "redacted_total": red["redacted_total"],
        "redacted_breakdown": red["redacted_breakdown"],
        "redacted_preview": preview,
    }
