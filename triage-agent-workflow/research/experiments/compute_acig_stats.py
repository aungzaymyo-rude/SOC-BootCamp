#!/usr/bin/env python3
"""Automated ACIG Option A statistical post-processing (zero LLM calls).

Reads completed `cases_llm_only.csv` exports from `research/results/` and prints /
writes:
  1. Per-scenario & combined micro/macro metrics (`engine=llm_only`)
  2. 1,000-resample 95% bootstrap CIs for F1, Specificity, Brier (raw/final), ECE (raw/final)
  3. Exact two-sided McNemar's test comparing paired runs (e.g. nemotron B3 vs qwen2.5:1.5b B3,
     or B3 vs B0/B1/B2 once complete)
  4. Selective-classification / auto-close risk-coverage at tau = 80%, 85%, 90%

Usage:
  python3 triage-agent-workflow/research/experiments/compute_acig_stats.py
"""

from __future__ import annotations

import csv
import json
import math
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
OUT_JSON = RESULTS_DIR / "acig_stats_summary.json"
OUT_MD = RESULTS_DIR / "acig_stats_summary.md"

# Latest verified 100%-coverage B3 runs per model (auto-discovers SC04-SC06 when completed!)
NEMOTRON_GLOBS = [
    ("SC01_windows_endpoint", "SC01_windows_endpoint_B3_20261228T100137Z"),
    ("SC02_linux_endpoint", "SC02_linux_endpoint_B3_20270101T104943Z"),
    ("SC03_email_phishing", "SC03_email_phishing_B3_20270101T112333Z"),
    ("SC04_cloud_identity", "SC04_cloud_identity_B3_2027*"),
    ("SC05_agentic_artex", "SC05_agentic_artex_B3_2027*"),
    ("SC06_network_web_proxy", "SC06_network_web_proxy_B3_2027*"),
]

QWEN15_DIRS = [
    ("SC01_windows_endpoint", "SC01_windows_endpoint_B3_20261228T070519Z"),
    ("SC02_linux_endpoint", "SC02_linux_endpoint_B3_20261228T072751Z"),
    ("SC03_email_phishing", "SC03_email_phishing_B3_20261228T074719Z"),
    ("SC04_cloud_identity", "SC04_cloud_identity_B3_20261228T082638Z"),
    ("SC05_agentic_artex", "SC05_agentic_artex_B3_20261228T084200Z"),
    ("SC06_network_web_proxy", "SC06_network_web_proxy_B3_20261228T085937Z"),
]


def _load_cases(folder: Path) -> list[dict[str, Any]]:
    csv_p = folder / "cases_llm_only.csv"
    if not csv_p.is_file():
        return []
    out: list[dict[str, Any]] = []
    with csv_p.open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            gt = str(r.get("ground_truth") or "").strip().upper()
            if gt not in ("TP_MALICIOUS", "FP_BENIGN"):
                continue
            sc = str(r.get("ai_scale") or "").strip().upper()
            y_true = 1 if gt == "TP_MALICIOUS" else 0
            y_pred = 0 if sc == "BENIGN" else 1
            rc = float(r.get("raw_conf") or 0.0) / 100.0
            fc = float(r.get("final_conf") or 0.0) / 100.0
            p_raw = rc if y_pred == 1 else (1.0 - rc)
            p_fin = fc if y_pred == 1 else (1.0 - fc)
            out.append({
                "case_id": r.get("case_id", ""),
                "rule_name": r.get("rule_name", ""),
                "domain": r.get("domain", ""),
                "y_true": y_true,
                "y_pred": y_pred,
                "raw_conf": float(r.get("raw_conf") or 0.0),
                "final_conf": float(r.get("final_conf") or 0.0),
                "scale": sc,
                "p_raw": p_raw,
                "p_fin": p_fin,
                "capped": str(r.get("capped") or "").lower() == "true",
            })
    return out


def _metrics(rows: list[dict[str, Any]]) -> dict[str, float]:
    tp = sum(1 for r in rows if r["y_true"] == 1 and r["y_pred"] == 1)
    fp = sum(1 for r in rows if r["y_true"] == 0 and r["y_pred"] == 1)
    tn = sum(1 for r in rows if r["y_true"] == 0 and r["y_pred"] == 0)
    fn = sum(1 for r in rows if r["y_true"] == 1 and r["y_pred"] == 0)
    n = len(rows)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    spec = tn / (tn + fp) if (tn + fp) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn) - (fp * fn)) / denom if denom else 0.0
    b_raw = sum((r["p_raw"] - r["y_true"]) ** 2 for r in rows) / n if n else 0.0
    b_fin = sum((r["p_fin"] - r["y_true"]) ** 2 for r in rows) / n if n else 0.0
    # 10-bin ECE on stated confidence vs binary correctness
    def _ece(conf_key: str) -> float:
        if not n:
            return 0.0
        err = 0.0
        for b in range(10):
            lo, hi = b * 10.0, (b + 1) * 10.0
            grp = [r for r in rows if (lo <= r[conf_key] < hi) or (b == 9 and r[conf_key] == 100.0)]
            if not grp:
                continue
            acc_b = sum(1 for r in grp if r["y_true"] == r["y_pred"]) / len(grp)
            conf_b = sum(r[conf_key] / 100.0 for r in grp) / len(grp)
            err += (len(grp) / n) * abs(acc_b - conf_b)
        return err

    return {
        "n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": prec, "recall": rec, "f1": f1,
        "specificity": spec, "mcc": mcc,
        "raw_brier": b_raw, "final_brier": b_fin,
        "raw_ece": _ece("raw_conf"), "final_ece": _ece("final_conf"),
    }


def _bootstrap_cis(rows: list[dict[str, Any]], n_boot: int = 1000, seed: int = 42) -> dict[str, list[float]]:
    if not rows:
        return {}
    rng = random.Random(seed)
    keys = ("f1", "specificity", "raw_brier", "final_brier", "raw_ece", "final_ece")
    samples: dict[str, list[float]] = {k: [] for k in keys}
    m = len(rows)
    for _ in range(n_boot):
        draw = [rows[rng.randrange(m)] for _ in range(m)]
        met = _metrics(draw)
        for k in keys:
            samples[k].append(met[k])
    out: dict[str, list[float]] = {}
    for k in keys:
        vals = sorted(samples[k])
        lo = vals[int(0.025 * (n_boot - 1))]
        hi = vals[int(0.975 * (n_boot - 1))]
        out[k] = [round(lo, 4), round(hi, 4)]
    return out


def _risk_coverage(rows: list[dict[str, Any]], taus: tuple[int, ...] = (80, 85, 90)) -> dict[str, Any]:
    out: dict[str, Any] = {}
    n = len(rows)
    for tau in taus:
        ra = sum(1 for r in rows if r["scale"] == "BENIGN" and r["raw_conf"] >= tau)
        rf = sum(1 for r in rows if r["scale"] == "BENIGN" and r["raw_conf"] >= tau and r["y_true"] == 1)
        fa = sum(1 for r in rows if r["scale"] == "BENIGN" and r["final_conf"] >= tau)
        ff = sum(1 for r in rows if r["scale"] == "BENIGN" and r["final_conf"] >= tau and r["y_true"] == 1)
        out[f"tau_{tau}"] = {
            "raw_auto_closed": ra, "raw_cov_pct": round(100.0 * ra / n, 1) if n else 0.0, "raw_fn": rf,
            "final_auto_closed": fa, "final_cov_pct": round(100.0 * fa / n, 1) if n else 0.0, "final_fn": ff,
            "fn_reduction_pct": round(100.0 * (rf - ff) / rf, 1) if rf > 0 else 0.0,
        }
    return out


def _exact_mcnemar(a_rows: list[dict[str, Any]], b_rows: list[dict[str, Any]]) -> dict[str, Any]:
    # Pair by (scenario_index, y_true, rule_name) or exact index within completed matching scenarios
    n = min(len(a_rows), len(b_rows))
    b = c = 0
    for ra, rb in zip(a_rows[:n], b_rows[:n]):
        ca = (ra["y_true"] == ra["y_pred"])
        cb = (rb["y_true"] == rb["y_pred"])
        if ca and not cb:
            b += 1
        elif not ca and cb:
            c += 1
    tot = b + c
    if tot == 0:
        return {"pairs": n, "a_only_right": 0, "b_only_right": 0, "p_value_exact": 1.0}
    k = min(b, c)
    p = min(1.0, 2.0 * sum(math.comb(tot, i) * (0.5 ** tot) for i in range(k + 1)))
    return {"pairs": n, "a_only_right": b, "b_only_right": c, "p_value_exact": round(p, 6)}


def _resolve_latest(pattern: str) -> Path | None:
    if "*" not in pattern:
        p = RESULTS_DIR / pattern
        return p if p.is_dir() else None
    matches = sorted(m for m in RESULTS_DIR.glob(pattern) if m.is_dir() and (m / "cases_llm_only.csv").is_file())
    best = None
    for m in matches:
        rows = _load_cases(m)
        if len(rows) == 24:
            best = m
    return best


def main() -> None:
    nem_scens: dict[str, list[dict[str, Any]]] = {}
    nem_all: list[dict[str, Any]] = []
    q15_paired: list[dict[str, Any]] = []
    for sid, pat in NEMOTRON_GLOBS:
        folder = _resolve_latest(pat)
        if folder is not None:
            rows = _load_cases(folder)
            if len(rows) == 24:
                nem_scens[sid] = rows
                nem_all.extend(rows)
                qmatch = dict(QWEN15_DIRS).get(sid)
                if qmatch:
                    q15_paired.extend(_load_cases(RESULTS_DIR / qmatch))

    q15_all: list[dict[str, Any]] = []
    for _, dname in QWEN15_DIRS:
        q15_all.extend(_load_cases(RESULTS_DIR / dname))

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "nemotron_b3_completed_scenarios": list(nem_scens.keys()),
        "nemotron_b3": {
            "metrics": {k: round(v, 4) if isinstance(v, float) else v for k, v in _metrics(nem_all).items()},
            "bootstrap_95ci": _bootstrap_cis(nem_all),
            "risk_coverage": _risk_coverage(nem_all),
        },
        "qwen15_b3_full": {
            "metrics": {k: round(v, 4) if isinstance(v, float) else v for k, v in _metrics(q15_all).items()},
            "bootstrap_95ci": _bootstrap_cis(q15_all),
            "risk_coverage": _risk_coverage(q15_all),
        },
        "mcnemar_nemotron_vs_qwen15_matched": _exact_mcnemar(nem_all, q15_paired),
    }

    OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    nm = summary["nemotron_b3"]["metrics"]
    nci = summary["nemotron_b3"]["bootstrap_95ci"]
    qm = summary["qwen15_b3_full"]["metrics"]
    qci = summary["qwen15_b3_full"]["bootstrap_95ci"]
    mc = summary["mcnemar_nemotron_vs_qwen15_matched"]
    nrc = summary["nemotron_b3"]["risk_coverage"]
    qrc = summary["qwen15_b3_full"]["risk_coverage"]

    md = [
        "# VaultSOC ACIG Option A — Automated Statistical Summary",
        "",
        f"- **Generated (UTC):** `{summary['generated_at']}`",
        f"- **Completed `nemotron` `B3` scenarios:** `{len(nem_scens)}/6` (`{', '.join(nem_scens.keys())}`)",
        "",
        "## 1. Point Estimates & 1,000-Resample 95% Bootstrap CIs",
        "",
        "| Run (`engine=llm_only`) | n | F1 (95% CI) | Specificity (95% CI) | Brier Raw → Final | ECE Raw → Final |",
        "| --- | ---: | :---: | :---: | :---: | :---: |",
        f"| `nemotron B3` (`{len(nem_scens)}/6`) | `{nm['n']}` | `{nm['f1']:.4f}` (`{nci['f1'][0]}–{nci['f1'][1]}`) | `{nm['specificity']:.4f}` (`{nci['specificity'][0]}–{nci['specificity'][1]}`) | `{nm['raw_brier']:.4f} → {nm['final_brier']:.4f}` | `{nm['raw_ece']:.4f} → {nm['final_ece']:.4f}` |",
        f"| `qwen2.5:1.5b B3` (`6/6`) | `{qm['n']}` | `{qm['f1']:.4f}` (`{qci['f1'][0]}–{qci['f1'][1]}`) | `{qm['specificity']:.4f}` (`{qci['specificity'][0]}–{qci['specificity'][1]}`) | `{qm['raw_brier']:.4f} → {qm['final_brier']:.4f}` | `{qm['raw_ece']:.4f} → {qm['final_ece']:.4f}` |",
        "",
        "## 2. Exact Two-Sided McNemar Test (`nemotron B3` vs. `qwen2.5:1.5b B3`, Matched Scenarios)",
        "",
        f"- **Pairs:** `{mc['pairs']}` · **`nemotron` only right:** `{mc['a_only_right']}` · **`qwen1.5b` only right:** `{mc['b_only_right']}` · **Exact `p`:** `{mc['p_value_exact']}`",
        "",
        "## 3. Selective-Classification Auto-Close Risk–Coverage (`Step-5` Safety Gate)",
        "",
        "| Run | `τ` | Raw Auto-Closed (FN) | Final `+Step-5` Auto-Closed (FN) | Missed-Attack Reduction |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for tau in ("tau_80", "tau_85", "tau_90"):
        lbl = tau.replace("tau_", "") + "%"
        r1 = nrc[tau]
        md.append(f"| `nemotron B3` | `{lbl}` | `{r1['raw_auto_closed']}` (`{r1['raw_fn']}`) | `{r1['final_auto_closed']}` (`{r1['final_fn']}`) | `{r1['fn_reduction_pct']}%` |")
    for tau in ("tau_80", "tau_85", "tau_90"):
        lbl = tau.replace("tau_", "") + "%"
        r2 = qrc[tau]
        md.append(f"| `qwen2.5:1.5b B3` | `{lbl}` | `{r2['raw_auto_closed']}` (`{r2['raw_fn']}`) | `{r2['final_auto_closed']}` (`{r2['final_fn']}`) | `{r2['fn_reduction_pct']}%` |")

    OUT_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    print(f"\nSAVED -> {OUT_JSON} & {OUT_MD}")


if __name__ == "__main__":
    main()
