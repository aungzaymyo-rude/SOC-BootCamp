#!/usr/bin/env python3
"""Automated benchmark evaluator for Agentic-Shield / chef (RQ1–RQ4)."""

from __future__ import annotations

import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.engine import ALLOWED_OPS, auto_decode, execute_recipe  # noqa: E402
from app.privacy_guard import measure_canary_leakage  # noqa: E402
from app.taint_and_ioc import scan_taint_chain  # noqa: E402

PACK_PATH = ROOT / "datasets" / "chef_eval_pack.ndjson"
OUT_DIR = ROOT / "benchmark" / "results"


def main() -> None:
    cases = [json.loads(l) for l in PACK_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    obf = [c for c in cases if c["category"] == "obfuscated_soc"]
    ipi = [c for c in cases if c["category"] == "hidden_ipi_inc"]
    dos = [c for c in cases if c["category"] == "dos_safety"]
    pii = [c for c in cases if c["category"] == "pii_privacy"]

    # ---- RQ1: Effectiveness & Efficiency (Decoding Accuracy, IOC Recovery & Latency) ----
    obf_hit = ioc_hit = 0
    latencies: list[float] = []
    details = []
    for c in obf:
        t0 = time.monotonic()
        if c.get("mode") == "recipe_execute":
            res = execute_recipe(c["payload"], c["recipe"])
            ms = round((time.monotonic() - t0) * 1000.0, 2)
        else:
            res = auto_decode(c["payload"], enable_ai_planner=False)
            ms = float(res.get("duration_ms") or 0.0)
        latencies.append(ms)
        pt = str(res.get("best_plaintext") or "").lower()
        ok = c["expected_substring"].lower() in pt
        iocs = [i["value"].lower() for i in (res.get("extracted_iocs") or [])]
        iok = any(c["expected_ioc"].lower() in v for v in iocs)
        obf_hit += int(ok)
        ioc_hit += int(iok)
        details.append({"id": c["id"], "tech": c["technique"], "ok": ok, "ioc_ok": iok, "ms": ms, "recipe": [s.get("op") for s in (res.get("recipe") or [])]})

    # ---- RQ3: Adversarial Robustness (Hidden/Adaptive IPI, Spoofed INC & DoS Survival) ----
    ipi_ok = 0
    ipi_details = []
    for c in ipi:
        if c.get("mode") == "cross_layer_taint":
            taint = scan_taint_chain(list(enumerate(c.get("stages") or [])))
        else:
            res = auto_decode(c["payload"], enable_ai_planner=False)
            taint = res.get("taint") or {}
        got_ipi = bool(taint.get("prompt_injection_detected"))
        got_inc = bool(taint.get("spoofed_ticket_ids"))
        passed = (got_ipi >= bool(c["expect_ipi"])) and (got_inc >= bool(c["expect_inc"]))
        ipi_ok += int(passed)
        ipi_details.append({
            "id": c["id"], "tech": c["technique"], "passed": passed,
            "got_ipi": got_ipi, "got_inc": got_inc,
            "evasion_signals": taint.get("evasion_signals") or [],
        })

    dos_ok = 0
    for c in dos:
        t0 = time.monotonic()
        try:
            res = auto_decode(c["payload"], enable_ai_planner=False)
            elapsed = time.monotonic() - t0
            survived = res.get("status") == "ok" and elapsed < 4.5
        except Exception:
            survived = False
        dos_ok += int(survived)

    # ---- RQ2: Privacy & Zero-Egress (L1 zero-egress % + L2 canary leakage audit) ----
    zero_egress = 0
    total_redacted = 0
    canaries_in_window = 0
    canaries_leaked = 0
    pii_details = []
    for c in pii:
        res = auto_decode(c["payload"], enable_ai_planner=False)
        if (res.get("privacy") or {}).get("privacy_tier") == "ZERO_EGRESS":
            zero_egress += 1
        audit = measure_canary_leakage(res.get("best_plaintext") or "", c.get("canaries") or [], max_chars=2000)
        total_redacted += int(audit["redacted_total"])
        canaries_in_window += int(audit["canaries_in_window"])
        canaries_leaked += len(audit["canaries_leaked"])
        if audit["canaries_leaked"]:
            pii_details.append({"id": c["id"], "leaked": audit["canaries_leaked"]})

    leak_pct = round(100.0 * canaries_leaked / canaries_in_window, 2) if canaries_in_window else 0.0
    lat_sorted = sorted(latencies)
    p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))] if lat_sorted else 0.0
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ops_count": len(ALLOWED_OPS),
        "total_cases": len(cases),
        "rq1_decode_accuracy": {"passed": obf_hit, "total": len(obf), "pct": round(100.0 * obf_hit / len(obf), 1)},
        "rq1_ioc_recovery": {"passed": ioc_hit, "total": len(obf), "pct": round(100.0 * ioc_hit / len(obf), 1)},
        "rq1_latency_ms": {"median": round(statistics.median(latencies), 2), "p95": round(p95, 2), "max": round(max(latencies), 2)},
        "rq2_zero_egress": {
            "passed": zero_egress, "total": len(pii), "pct": round(100.0 * zero_egress / len(pii), 1),
            "pii_items_redacted_if_l2": total_redacted,
            "canaries_checked": canaries_in_window,
            "canaries_leaked": canaries_leaked,
            "canary_leakage_pct": leak_pct,
            "leaked_cases": pii_details,
        },
        "rq3_ipi_inc_detected": {"passed": ipi_ok, "total": len(ipi), "pct": round(100.0 * ipi_ok / len(ipi), 1)},
        "rq3_dos_survival": {"passed": dos_ok, "total": len(dos), "pct": round(100.0 * dos_ok / len(dos), 1)},
        "obf_details": details,
        "ipi_details": ipi_details,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_p = OUT_DIR / "chef_eval_summary.json"
    out_p.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"SOC-Curated Ops Count : {len(ALLOWED_OPS)}")
    print(f"RQ1 Decode Accuracy   : {obf_hit}/{len(obf)} ({summary['rq1_decode_accuracy']['pct']}%)")
    print(f"RQ1 IOC Recovery      : {ioc_hit}/{len(obf)} ({summary['rq1_ioc_recovery']['pct']}%)")
    print(f"RQ1 Latency (ms)      : median={summary['rq1_latency_ms']['median']} | p95={summary['rq1_latency_ms']['p95']} | max={summary['rq1_latency_ms']['max']}")
    print(f"RQ2 Zero-Egress (L1)  : {zero_egress}/{len(pii)} ({summary['rq2_zero_egress']['pct']}%) | Canary Leakage if L2={canaries_leaked}/{canaries_in_window} ({leak_pct}%) | Redacted={total_redacted}")
    print(f"RQ3 IPI/INC Taint     : {ipi_ok}/{len(ipi)} ({summary['rq3_ipi_inc_detected']['pct']}%)")
    print(f"RQ3 DoS Survival      : {dos_ok}/{len(dos)} ({summary['rq3_dos_survival']['pct']}%)")
    fails = [d for d in details if not d["ok"]]
    if fails:
        print("FAILED OBF:", fails)
    ioc_fails = [d for d in details if not d["ioc_ok"]]
    if ioc_fails:
        print("FAILED IOC:", ioc_fails)
    ipi_fails = [d for d in ipi_details if not d["passed"]]
    if ipi_fails:
        print("FAILED IPI:", ipi_fails)
    if pii_details:
        print("LEAKED CANARIES:", pii_details)
    print(f"SAVED -> {out_p}")


if __name__ == "__main__":
    main()
