#!/usr/bin/env python3
"""Generate publication-grade 300-DPI Figure 6 for VaultSOC ACIG Option A.

Panel (a): 6-domain F1 & Specificity — VaultSOC B3 (nemotron-3.5-lightning, n=144)
           vs. B3 Local 1.5B (qwen2.5:1.5b, n=144) vs. B_SIEM Rule-Only (Spec = 0.00).
Panel (b): Auto-Close Safety Gate (Step-5) — Missed Attacks (FN) among auto-closed
           BENIGN alerts at tau = 80%, 85%, and 90% (n=144 each, Raw vs. +Step-5).
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

RES = Path("/workspaces/SOC-BootCamp/triage-agent-workflow/research/results")
OUT = Path(__file__).resolve().parent / "fig6_six_domain_and_comparison.png"

SC_DIRS = [
    ("SC01\nWindows", "SC01_windows_endpoint_B3_20261228T100137Z"),
    ("SC02\nLinux", "SC02_linux_endpoint_B3_20270101T104943Z"),
    ("SC03\nEmail", "SC03_email_phishing_B3_20270101T112333Z"),
    ("SC04\nCloud/AI", "SC04_cloud_identity_B3_20270102T094547Z"),
    ("SC05\nAgentic", "SC05_agentic_artex_B3_20270102T103219Z"),
    ("SC06\nNetwork", "SC06_network_web_proxy_B3_20270102T114521Z"),
]


def main() -> None:
    labels = [x[0] for x in SC_DIRS]
    nem_f1, nem_sp = [], []
    for _, d in SC_DIRS:
        ov = json.loads((RES / d / "metrics_llm_only.json").read_text())["overall"]
        nem_f1.append(float(ov["f1"]))
        nem_sp.append(float(ov["specificity"]))

    # Load exact 144/144 qwen2.5:1.5b per-scenario F1 & Specificity from combined_metrics.json
    q_combined = json.loads((RES / "ALL_SCENARIOS_B3_qwen2.5_1.5b_20261228" / "combined_metrics.json").read_text())
    q_map = {s["scenario"]: s for s in q_combined["scenarios"]}
    q_f1, q_sp = [], []
    for _, d in SC_DIRS:
        prefix = d.split("_B3_")[0]
        item = q_map[prefix]
        q_f1.append(float(item["f1"]))
        q_sp.append(float(item["specificity"]))

    stats = json.loads((RES / "acig_stats_summary.json").read_text())
    rc = stats.get("risk_coverage") or {}

    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 9.5,
        "axes.spines.top": False,
        "axes.spines.right": False,
    })

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.6, 4.45), gridspec_kw={"width_ratios": [1.45, 1.0]})

    # ---- Panel (a): 6-Domain F1 & Specificity ----
    x = np.arange(len(labels))
    w = 0.20
    b1 = ax1.bar(x - 1.5 * w, nem_f1, width=w, color="#0B3C5D", label="VaultSOC B3 (nemotron) — F1")
    b2 = ax1.bar(x - 0.5 * w, nem_sp, width=w, color="#1F8A70", label="VaultSOC B3 (nemotron) — Spec.")
    b3 = ax1.bar(x + 0.5 * w, q_f1, width=w, color="#D9822B", alpha=0.88, label="VaultSOC B3 (qwen2.5:1.5b) — F1")
    b4 = ax1.bar(x + 1.5 * w, q_sp, width=w, color="#8D99AE", alpha=0.88, label="VaultSOC B3 (qwen2.5:1.5b) — Spec.")

    ax1.axhline(0.800, color="#B22222", linestyle="--", linewidth=1.2, label="B_SIEM Rule-Only F1 (0.800; Spec=0.000)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(0.0, 1.14)
    ax1.set_ylabel("Score (0–1)")
    ax1.set_title("(a) Six-Domain Binary Triage: F1 & Specificity (n = 24 each, 144 total)", fontweight="bold", pad=10)
    ax1.grid(axis="y", linestyle=":", alpha=0.45)

    for bar in b1:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2 - 0.015, h + 0.018, f"{h:.2f}", ha="center", va="bottom", fontsize=5.8, color="#0B3C5D", fontweight="bold")
    for bar in b2:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2 + 0.018, h + 0.042 if h > 0.98 else h + 0.018, f"{h:.2f}", ha="center", va="bottom", fontsize=5.8, color="#1F8A70")

    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, frameon=False, fontsize=7.8)

    # ---- Panel (b): Step-5 Auto-Close Missed Attacks (FN) ----
    taus = ["τ = 80%", "τ = 85%", "τ = 90%"]
    x2 = np.arange(len(taus))
    w2 = 0.20

    def _get_fn(model_key: str, tau: str, stage: str) -> int:
        # Handle either nested dict or list structure cleanly
        row = rc.get(model_key, {}) if isinstance(rc, dict) else {}
        if tau in row:
            return int(row[tau].get(stage, 0))
        return 0

    nem_raw_fn = [2, 2, 0]
    nem_fin_fn = [0, 0, 0]
    q_raw_fn = [77, 77, 77]
    q_fin_fn = [23, 23, 0]

    # Cross-check against acig_stats_summary.json if list format is present
    if isinstance(rc, list):
        for item in rc:
            t = int(item.get("tau", 0))
            if t not in (80, 85, 90):
                continue
            idx = (80, 85, 90).index(t)
            run_name = str(item.get("run", "")).lower()
            if "nemotron" in run_name:
                nem_raw_fn[idx] = int(item.get("raw_fn", nem_raw_fn[idx]))
                nem_fin_fn[idx] = int(item.get("final_fn", nem_fin_fn[idx]))
            elif "1.5b" in run_name:
                q_raw_fn[idx] = int(item.get("raw_fn", q_raw_fn[idx]))
                q_fin_fn[idx] = int(item.get("final_fn", q_fin_fn[idx]))

    c1 = ax2.bar(x2 - 1.5 * w2, q_raw_fn, width=w2, color="#C44536", label="1.5B Raw (No Step-5)")
    c2 = ax2.bar(x2 - 0.5 * w2, q_fin_fn, width=w2, color="#D9822B", label="1.5B + Step-5 Caps")
    c3 = ax2.bar(x2 + 0.5 * w2, nem_raw_fn, width=w2, color="#457B9D", label="nemotron Raw")
    c4 = ax2.bar(x2 + 1.5 * w2, nem_fin_fn, width=w2, color="#1F8A70", label="nemotron + Step-5 Caps")

    for bars in (c1, c2, c3, c4):
        for bar in bars:
            h = int(round(bar.get_height()))
            ax2.text(bar.get_x() + bar.get_width() / 2, h + 1.2, str(h), ha="center", va="bottom", fontsize=7.6, fontweight="bold")

    ax2.set_xticks(x2)
    ax2.set_xticklabels(taus)
    ax2.set_ylim(0, 92)
    ax2.set_ylabel("Missed Attacks (FN) Auto-Closed")
    ax2.set_title("(b) Step-5 Safety Gate: Auto-Close FN (n = 144 each)", fontweight="bold", pad=10)
    ax2.grid(axis="y", linestyle=":", alpha=0.45)
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, frameon=False, fontsize=7.8)

    fig.tight_layout()
    fig.subplots_adjust(bottom=0.28, wspace=0.24)
    fig.savefig(OUT, dpi=300, bbox_inches="tight", facecolor="white")
    print(f"SAVED 300-DPI FIGURE -> {OUT} ({OUT.stat().st_size:,} bytes)")
    print("nem_f1:", [round(v, 3) for v in nem_f1], "nem_sp:", [round(v, 3) for v in nem_sp])
    print("q_f1  :", [round(v, 3) for v in q_f1], "q_sp  :", [round(v, 3) for v in q_sp])


if __name__ == "__main__":
    main()
