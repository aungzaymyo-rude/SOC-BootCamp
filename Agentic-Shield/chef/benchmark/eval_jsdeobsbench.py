#!/usr/bin/env python3
"""Stratified evaluator for Agentic-Shield / chef on cloned JsDeObsBench.

Note on dataset composition (honesty check):
  The public GitHub repository `Ch3nYe/JsDeObsBench` ships 11 paired
  `javascript-obfuscator` CodeNet strata (benign algorithmic JS, `.obf.js` <-> `.js`).
  The 4,515 malicious wild-JS subset referenced in the ACM CCS 2025 paper is NOT
  bundled in the public git repo.

Metrics reported per stratum (pure, unmodified inputs):
  - Survival / No-crash rate (%) & Latency (median / p95 / max ms)
  - L1 Zero-Egress rate (%)
  - Entropy delta (before -> after)
  - Token Jaccard similarity to ground-truth `.js` (raw obf vs. chef L1 output)
  - Improved / Unchanged / Degraded counts (honest diagnostic of where L1 helps
    vs. where AST/L2 deobfuscation is required!)
  - Benign false-positive taint rate (%) (RQ3 specificity on benign JS)
"""

from __future__ import annotations

import argparse
import json
import random
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.engine import auto_decode  # noqa: E402

JS_ROOT = ROOT / "datasets" / "external" / "JsDeObsBench" / "build_dataset"
OUT_DIR = ROOT / "benchmark" / "results"
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|https?://\S+")


def _token_jaccard(a: str, b: str) -> float:
    sa = set(_TOKEN_RE.findall(a))
    sb = set(_TOKEN_RE.findall(b))
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _discover_strata(base: Path) -> list[tuple[str, Path]]:
    strata: list[tuple[str, Path]] = []
    if not base.exists():
        return strata
    for child in sorted(base.iterdir()):
        if not child.is_dir() or child.name == "raw_dataset":
            continue
        if any(child.glob("*.obf.js")):
            strata.append((child.name, child))
        else:
            for sub in sorted(child.iterdir()):
                if sub.is_dir() and any(sub.glob("*.obf.js")):
                    strata.append((f"{child.name}/{sub.name}", sub))
    return strata


def _sample_pairs(stratum_dir: Path, per_stratum: int, rng: random.Random) -> list[tuple[Path, Path]]:
    obfs = sorted(stratum_dir.glob("*.obf.js"))
    pairs: list[tuple[Path, Path]] = []
    for obf in obfs:
        gt = obf.with_name(obf.name.replace(".obf.js", ".js"))
        if gt.exists():
            pairs.append((obf, gt))
    if len(pairs) > per_stratum:
        pairs = rng.sample(pairs, per_stratum)
    return pairs


def evaluate(per_stratum: int = 25, seed: int = 42, max_depth: int = 4) -> dict[str, Any]:
    rng = random.Random(seed)
    strata = _discover_strata(JS_ROOT)
    if not strata:
        raise FileNotFoundError(f"No JsDeObsBench strata found under {JS_ROOT}")

    stratum_reports: list[dict[str, Any]] = []
    all_lat: list[float] = []
    total_n = 0
    total_survived = 0
    total_zero_egress = 0
    total_fp_taint = 0
    total_improved = 0
    total_unchanged = 0
    total_degraded = 0
    total_ops_applied = 0
    raw_jaccs_all: list[float] = []
    dec_jaccs_all: list[float] = []

    for name, sdir in strata:
        pairs = _sample_pairs(sdir, per_stratum, rng)
        if not pairs:
            continue
        lats: list[float] = []
        raw_js: list[float] = []
        dec_js: list[float] = []
        ent_deltas: list[float] = []
        survived = zero_eg = fp_taint = imp = unch = deg = applied_n = 0

        for obf_p, gt_p in pairs:
            obf_txt = obf_p.read_text(encoding="utf-8", errors="replace")
            gt_txt = gt_p.read_text(encoding="utf-8", errors="replace")
            rj = _token_jaccard(obf_txt, gt_txt)
            raw_js.append(rj)
            raw_jaccs_all.append(rj)

            t0 = time.monotonic()
            try:
                res = auto_decode(obf_txt, max_depth=max_depth, enable_ai_planner=False)
                ms = round((time.monotonic() - t0) * 1000.0, 2)
                ok = res.get("status") == "ok" and ms < 4500.0
            except Exception:
                res = {}
                ms = round((time.monotonic() - t0) * 1000.0, 2)
                ok = False

            lats.append(ms)
            all_lat.append(ms)
            if ok:
                survived += 1
            if (res.get("privacy") or {}).get("privacy_tier") == "ZERO_EGRESS":
                zero_eg += 1
            taint = res.get("taint") or {}
            if taint.get("prompt_injection_detected") or taint.get("spoofed_ticket_ids"):
                fp_taint += 1
            if res.get("recipe"):
                applied_n += 1

            dec_txt = str(res.get("best_plaintext") or obf_txt)
            dj = _token_jaccard(dec_txt, gt_txt)
            dec_js.append(dj)
            dec_jaccs_all.append(dj)
            ent_deltas.append(float(res.get("entropy_delta") or 0.0))

            if dj > rj + 1e-4:
                imp += 1
            elif dj < rj - 1e-4:
                deg += 1
            else:
                unch += 1

        n = len(pairs)
        total_n += n
        total_survived += survived
        total_zero_egress += zero_eg
        total_fp_taint += fp_taint
        total_improved += imp
        total_unchanged += unch
        total_degraded += deg
        total_ops_applied += applied_n
        ls = sorted(lats)
        stratum_reports.append({
            "stratum": name,
            "n": n,
            "survival_pct": round(100.0 * survived / n, 1),
            "zero_egress_pct": round(100.0 * zero_eg / n, 1),
            "fp_taint_pct": round(100.0 * fp_taint / n, 1),
            "ops_applied_n": applied_n,
            "raw_jaccard_mean": round(statistics.mean(raw_js), 4),
            "chef_l1_jaccard_mean": round(statistics.mean(dec_js), 4),
            "improved": imp,
            "unchanged": unch,
            "degraded": deg,
            "mean_entropy_delta": round(statistics.mean(ent_deltas), 4),
            "latency_ms": {
                "median": round(statistics.median(lats), 2),
                "p95": round(ls[int(0.95 * (len(ls) - 1))], 2),
                "max": round(max(lats), 2),
            },
        })

    all_ls = sorted(all_lat)
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": "Ch3nYe/JsDeObsBench (public CodeNet javascript-obfuscator paired strata; malicious 4,515 subset not in public repo)",
        "seed": seed,
        "per_stratum": per_stratum,
        "max_depth": max_depth,
        "strata_count": len(stratum_reports),
        "total_samples": total_n,
        "overall": {
            "survival_pct": round(100.0 * total_survived / total_n, 2),
            "zero_egress_pct": round(100.0 * total_zero_egress / total_n, 2),
            "benign_fp_taint_count": total_fp_taint,
            "benign_fp_taint_pct": round(100.0 * total_fp_taint / total_n, 2),
            "ops_applied_count": total_ops_applied,
            "raw_jaccard_mean": round(statistics.mean(raw_jaccs_all), 4),
            "chef_l1_jaccard_mean": round(statistics.mean(dec_jaccs_all), 4),
            "improved": total_improved,
            "unchanged": total_unchanged,
            "degraded": total_degraded,
            "latency_ms": {
                "median": round(statistics.median(all_lat), 2),
                "p95": round(all_ls[int(0.95 * (len(all_ls) - 1))], 2),
                "max": round(max(all_lat), 2),
            },
        },
        "strata": stratum_reports,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_p = OUT_DIR / "jsdeobsbench_l1_summary.json"
    out_p.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"JsDeObsBench Strata   : {len(stratum_reports)} | Total samples: {total_n} (seed={seed}, depth={max_depth})")
    ov = summary["overall"]
    print(f"Survival / No-Crash   : {total_survived}/{total_n} ({ov['survival_pct']}%)")
    print(f"Zero-Egress (L1)      : {total_zero_egress}/{total_n} ({ov['zero_egress_pct']}%)")
    print(f"Benign FP Taint (RQ3) : {total_fp_taint}/{total_n} ({ov['benign_fp_taint_pct']}%)")
    print(f"Token Jaccard (raw->L1): {ov['raw_jaccard_mean']} -> {ov['chef_l1_jaccard_mean']} | imp={ov['improved']} unch={ov['unchanged']} deg={ov['degraded']} | applied={ov['ops_applied_count']}")
    print(f"Latency (ms)          : median={ov['latency_ms']['median']} | p95={ov['latency_ms']['p95']} | max={ov['latency_ms']['max']}")
    for s in stratum_reports:
        print(f"  - {s['stratum']:40s} n={s['n']:2d} surv={s['survival_pct']:5.1f}% fp_taint={s['fp_taint_pct']:4.1f}% app={s['ops_applied_n']:2d} jacc={s['raw_jaccard_mean']:.3f}->{s['chef_l1_jaccard_mean']:.3f} (imp/u/d={s['improved']}/{s['unchanged']}/{s['degraded']}) med={s['latency_ms']['median']}ms", flush=True)
    print(f"SAVED -> {out_p}")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-stratum", type=int, default=25)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-depth", type=int, default=4)
    args = ap.parse_args()
    evaluate(per_stratum=args.per_stratum, seed=args.seed, max_depth=args.max_depth)


if __name__ == "__main__":
    main()
