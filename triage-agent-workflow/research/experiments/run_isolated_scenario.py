#!/usr/bin/env python3
"""VaultSOC Isolated Scenario Research Runner (SC01-SC06 or ALL).

Runs category-isolated scenario(s) end-to-end through:
  Splunk-Light (:8089) -> Triage Agent (:8000) -> Tool Vault (:8020) -> Langfuse (:3000)

Guarantees:
  - Strict rule-pack isolation (only that scenario's rules active in Splunk-Light)
  - Balanced 1-alert-per-event deduplication by default (--one-per-event -> exact 24 cases: 16 TP + 8 Benign-FP)
  - Fair LLM-only research metrics (engine=llm_only; fallbacks explicitly tracked & excluded)
  - Deterministic pacing (1 alert at a time on CPU Ollama hosts -> high LLM coverage)
  - Full paper-ready artifact export (metrics_llm_only.json, metrics_all_engines.json,
    cases_llm_only.csv, run_records.json, summary.md, plus combined multi-domain table for --scenario ALL)
"""

from __future__ import annotations

import argparse
import json
import math
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SPLUNK_URL = "http://127.0.0.1:8089"
TRIAGE_URL = "http://127.0.0.1:8000"
RESULTS_ROOT = Path(__file__).resolve().parent.parent / "results"

ALL_SCENARIOS: list[str] = [
    "SC01_windows_endpoint",
    "SC02_linux_endpoint",
    "SC03_email_phishing",
    "SC04_cloud_identity",
    "SC05_agentic_artex",
    "SC06_network_web_proxy",
]

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0, "info": 0}


def http_json(method: str, url: str, data: Any = None, timeout: float = 30.0) -> Any:
    body = json.dumps(data).encode("utf-8") if data is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {}


def http_text(url: str, timeout: float = 30.0) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


def deduplicate_alerts_one_per_event(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep exactly 1 highest-severity representative alert per unique event_id (chronological order)."""
    best_by_event: dict[Any, dict[str, Any]] = {}
    for al in alerts:
        eid = al.get("event_id")
        key = eid if eid is not None else al.get("alert_id")
        sev = _SEV_RANK.get(str(al.get("severity") or "").strip().lower(), -1)
        prev = best_by_event.get(key)
        if prev is None:
            best_by_event[key] = al
        else:
            prev_sev = _SEV_RANK.get(str(prev.get("severity") or "").strip().lower(), -1)
            if sev > prev_sev:
                best_by_event[key] = al
    return sorted(
        best_by_event.values(),
        key=lambda a: (int(a.get("event_id") or 0), str(a.get("alert_id") or "")),
    )


def wait_case_done(case_id: str, timeout_s: float = 240.0) -> dict[str, Any]:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        c = http_json("GET", f"{TRIAGE_URL}/cases/{case_id}", timeout=15.0)
        st = str(c.get("pipeline_status") or "")
        if st not in ("QUEUED", "PROCESSING"):
            return c
        time.sleep(2.5)
    raise TimeoutError(f"Case {case_id} did not finish within {timeout_s}s")


def warmup_active_llm() -> tuple[str, str]:
    """Send a tiny 1-token warm-up call to Ollama so the active model is pinned in RAM before Alert #1."""
    cfg = http_json("GET", f"{TRIAGE_URL}/api/config/llm", timeout=15.0)
    endpoint = str(cfg.get("endpoint") or "").rstrip("/")
    models = cfg.get("models") or []
    model = str(models[0]) if models else str(cfg.get("model") or "")
    if endpoint and model and "openrouter.ai" not in endpoint:
        t0 = time.monotonic()
        print(f"Warming up remote/local LLM {model} at {endpoint} (max_tokens=1)...")
        try:
            http_json(
                "POST",
                f"{endpoint}/chat/completions",
                {
                    "model": model,
                    "messages": [{"role": "user", "content": "OK"}],
                    "max_tokens": 1,
                    "stream": False,
                },
                timeout=90.0,
            )
            print(f"  Warm-up complete in {time.monotonic() - t0:.1f}s (model resident in RAM).")
        except Exception as exc:
            print(f"  Warm-up warning ({time.monotonic() - t0:.1f}s): {exc}")
    return endpoint, model


def _fmt(val: Any) -> str:
    return "—" if val is None else str(val)


def _safe_div(num: float, den: float) -> float | None:
    return round(num / den, 4) if den > 0 else None


def _compute_mcc(tp: int, fp: int, tn: int, fn: int) -> float | None:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return round(((tp * tn) - (fp * fn)) / denom, 4) if denom > 0 else None


def run_scenario(
    scenario_id: str,
    *,
    ablation: str = "B3",
    model_override: str = "",
    max_alerts: int = 0,
    runs: int = 1,
    workers: int = 1,
    auto_react: bool = False,
    one_per_event: bool = True,
    clear_before: bool = True,
    save_snapshot: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = RESULTS_ROOT / f"{scenario_id}_{ablation}_{stamp}"
    if not dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Configure deterministic pre-flight state
    if not dry_run:
        if model_override:
            cfg_cur = http_json("GET", f"{TRIAGE_URL}/api/config/llm", timeout=15.0)
            ep_cur = str(cfg_cur.get("endpoint") or "").rstrip("/")
            if ep_cur and "openrouter.ai" not in ep_cur:
                http_json(
                    "POST",
                    f"{TRIAGE_URL}/api/config/llm",
                    {"provider": "ollama", "base_url": ep_cur, "models": [model_override]},
                    timeout=20.0,
                )
        http_json("POST", f"{TRIAGE_URL}/api/config/workers", {"workers": workers})
        http_json("POST", f"{TRIAGE_URL}/api/config/autoreact", {"enabled": auto_react})
        http_json("POST", f"{TRIAGE_URL}/api/config/ablation", {"ablation": ablation})
        http_json("POST", f"{SPLUNK_URL}/api/config/forwarding", {"enabled": False})
        endpoint_used, active_model = warmup_active_llm()
        if clear_before:
            http_json("DELETE", f"{TRIAGE_URL}/cases?scope=all&include_memory=true")
    else:
        endpoint_used, active_model = "dry-run", model_override or "dry-run"

    run_records: list[dict[str, Any]] = []
    t_suite = time.monotonic()
    last_selected_count = 0
    last_raw_alert_count = 0

    for run_idx in range(1, runs + 1):
        print(f"\n=== [{scenario_id} | {ablation} | Run {run_idx}/{runs}] Activating isolated rule pack & dataset ===")
        act = http_json(
            "POST",
            f"{SPLUNK_URL}/api/scenarios/{scenario_id}/activate",
            {"clear_data": True, "ingest_dataset": True, "auto_forward": False},
            timeout=30.0,
        )
        print(
            f"  Rules active: {act.get('sigma_rules_loaded', 0)} sigma + {act.get('core_rules_allowed', 0)} core | "
            f"Events ingested: {act.get('events_ingested', 0)} | Raw alerts fired: {act.get('alerts_created', 0)}"
        )

        alerts = http_json("GET", f"{SPLUNK_URL}/api/alerts?limit=500").get("alerts", [])
        active_alerts = [
            a for a in alerts
            if a.get("status") == "OPEN" and (a.get("forward_status") or "PENDING") != "FORWARDED"
        ]
        last_raw_alert_count = len(active_alerts)
        if one_per_event:
            active_alerts = deduplicate_alerts_one_per_event(active_alerts)
            print(f"  Deduplicated {last_raw_alert_count} raw alert(s) -> {len(active_alerts)} unique-event alert(s) (--one-per-event)")
        if max_alerts > 0:
            active_alerts = active_alerts[:max_alerts]
        last_selected_count = len(active_alerts)

        if dry_run:
            print(f"  [DRY-RUN] Ready to forward {len(active_alerts)} alert(s) (skipping LLM triage).")
            continue

        print(f"  Forwarding {len(active_alerts)} alert(s) sequentially (workers={workers})...")
        for idx, al in enumerate(active_alerts, 1):
            aid = al["alert_id"]
            rname = al.get("rule_name", "")
            t0 = time.monotonic()
            fwd = http_json("POST", f"{SPLUNK_URL}/api/forward-alert/{aid}?async_mode=true")
            cid = (fwd.get("triage") or {}).get("case_id") or ""
            if not cid:
                print(f"  [{idx}/{len(active_alerts)}] SKIP: no case_id returned for {aid}")
                continue
            done = wait_case_done(cid, timeout_s=420.0)
            elapsed = round(time.monotonic() - t0, 1)
            sr = done.get("structured_result") or {}
            cd = done.get("confidence_detail") or {}
            tok = done.get("token_usage") or {}
            rec = {
                "run": run_idx,
                "scenario_id": scenario_id,
                "event_id": al.get("event_id"),
                "alert_id": aid,
                "case_id": cid,
                "rule_name": rname,
                "playbook_id": done.get("playbook_id"),
                "llm_used": bool(done.get("llm_used")),
                "model_used": done.get("model_used"),
                "verdict": sr.get("verdict"),
                "raw_confidence": cd.get("raw_confidence"),
                "final_confidence": cd.get("confidence"),
                "band_id": cd.get("band_id"),
                "steps_completed": cd.get("steps_label"),
                "ground_truth": (done.get("ground_truth") or {}).get("label"),
                "prompt_tokens": tok.get("prompt_tokens", 0),
                "completion_tokens": tok.get("completion_tokens", 0),
                "wall_s": elapsed,
            }
            run_records.append(rec)
            print(
                f"  [{idx}/{len(active_alerts)}] {cid} | {rec['playbook_id']} | "
                f"model={rec['model_used']} | verdict={rec['verdict']} ({rec['final_confidence']}%) | "
                f"gt={rec['ground_truth']} | {elapsed}s"
            )

    if dry_run:
        return {
            "scenario_id": scenario_id,
            "dry_run": True,
            "raw_alerts": last_raw_alert_count,
            "selected_alerts": last_selected_count,
            "one_per_event": one_per_event,
        }

    # 2. Fetch fair LLM-only metrics + all-engine comparison
    http_json("POST", f"{TRIAGE_URL}/api/research/auto-label", {"include_hitl": False})
    metrics_llm = http_json("GET", f"{TRIAGE_URL}/api/research/metrics?source=all&engine=llm_only")
    metrics_all = http_json("GET", f"{TRIAGE_URL}/api/research/metrics?source=all&engine=all")
    csv_llm = http_text(f"{TRIAGE_URL}/api/research/export.csv?source=all&engine=llm_only")

    snap_tag = f"{scenario_id}-{ablation}-r{runs}-{stamp}"
    snap = None
    if save_snapshot:
        snap = http_json(
            "POST",
            f"{TRIAGE_URL}/api/research/snapshots",
            {"tag": snap_tag, "source": "all", "notes": f"Isolated scenario {scenario_id} ({ablation}, runs={runs}, one_per_event={one_per_event})"},
        )

    # 3. Export reproducible artifact bundle
    (out_dir / "run_records.json").write_text(json.dumps(run_records, indent=2) + "\n", encoding="utf-8")
    (out_dir / "metrics_llm_only.json").write_text(json.dumps(metrics_llm, indent=2) + "\n", encoding="utf-8")
    (out_dir / "metrics_all_engines.json").write_text(json.dumps(metrics_all, indent=2) + "\n", encoding="utf-8")
    (out_dir / "cases_llm_only.csv").write_text(csv_llm, encoding="utf-8")

    c = metrics_llm.get("counts") or {}
    o = metrics_llm.get("overall") or {}
    eff = metrics_llm.get("efficiency") or {}
    total_wall = round(time.monotonic() - t_suite, 1)

    tp, fp, tn, fn = int(o.get("tp") or 0), int(o.get("fp") or 0), int(o.get("tn") or 0), int(o.get("fn") or 0)
    spec = o.get("specificity") if o.get("specificity") is not None else _safe_div(tn, tn + fp)
    fpr = o.get("fpr") if o.get("fpr") is not None else _safe_div(fp, fp + tn)
    fnr = o.get("fnr") if o.get("fnr") is not None else _safe_div(fn, fn + tp)
    mcc = o.get("mcc") if o.get("mcc") is not None else _compute_mcc(tp, fp, tn, fn)
    f1_pos = o.get("f1")
    f1_neg = _safe_div(2 * tn, 2 * tn + fp + fn)
    macro_f1 = round((f1_pos + f1_neg) / 2.0, 4) if (f1_pos is not None and f1_neg is not None) else None

    md = (
        f"# Isolated Scenario Run Summary — `{scenario_id}` ({ablation})\n\n"
        f"- **Timestamp (UTC):** `{stamp}`\n"
        f"- **Model / Endpoint:** `{active_model or 'unknown'}` @ `{endpoint_used or 'default'}`\n"
        f"- **Selection Mode:** `{'one-per-event (balanced)' if one_per_event else 'all-alerts'}` "
        f"(`{last_selected_count}` selected from `{last_raw_alert_count}` raw fired alerts)\n"
        f"- **Runs:** `{runs}` · **Alerts Processed:** `{len(run_records)}` · **Wall Time:** `{total_wall}s`\n"
        f"- **Research Snapshot Tag:** `{snap_tag if snap else 'none'}`\n"
        f"- **LLM Coverage (Fair Metric):** `{c.get('llm_completed_cases', 0)}/{c.get('completed_all_engines', 0)}` "
        f"(`{_fmt(c.get('llm_coverage_pct'))}%`) · Fallback Excluded: `{c.get('fallback_excluded_count', 0)}`\n\n"
        f"## Fair Agentic Metrics (`engine=llm_only`)\n\n"
        f"| Metric | Value |\n|---|---|\n"
        f"| Labeled Binary Cases (`n`) | `{o.get('n', 0)}` (TP={tp}, FP={fp}, TN={tn}, FN={fn}) |\n"
        f"| Accuracy / Balanced Accuracy | `{_fmt(o.get('accuracy'))}` / `{_fmt(o.get('balanced_accuracy'))}` |\n"
        f"| Precision / Recall / F1 | `{_fmt(o.get('precision'))}` / `{_fmt(o.get('recall'))}` / `{_fmt(f1_pos)}` |\n"
        f"| Specificity (TNR) / FPR / FNR | `{_fmt(spec)}` / `{_fmt(fpr)}` / `{_fmt(fnr)}` |\n"
        f"| MCC / Macro-F1 | `{_fmt(mcc)}` / `{_fmt(macro_f1)}` |\n"
        f"| Brier (Raw → Final, Δ) | `{_fmt(o.get('raw_brier'))}` → `{_fmt(o.get('final_brier'))}` (`{_fmt(o.get('brier_delta'))}`) |\n"
        f"| ECE (Raw → Final, Δ) | `{_fmt(o.get('raw_ece'))}` → `{_fmt(o.get('final_ece'))}` (`{_fmt(o.get('ece_delta'))}`) |\n"
        f"| Step-5 Calibration Caps (Helped / Hurt) | `{o.get('capped_count', 0)}` (`{_fmt(o.get('capped_rate'))}`) · Helped `{o.get('cap_helped', 0)}` / Hurt `{o.get('cap_hurt', 0)}` |\n"
        f"| Mean Latency / Avg Tokens | `{_fmt(eff.get('mean_latency_ms'))} ms` / `{_fmt(eff.get('mean_tokens_per_llm_case'))}` |\n"
    )
    (out_dir / "summary.md").write_text(md, encoding="utf-8")
    print(f"\nSAVED ARTIFACTS -> {out_dir}")
    print(md)
    return {
        "scenario_id": scenario_id,
        "out_dir": str(out_dir),
        "model": active_model,
        "ablation": ablation,
        "counts": c,
        "overall": {**o, "specificity": spec, "fpr": fpr, "fnr": fnr, "mcc": mcc, "macro_f1": macro_f1},
        "efficiency": eff,
        "wall_s": total_wall,
    }


def run_all_scenarios(**kwargs: Any) -> Path | None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    ablation = kwargs.get("ablation", "B3")
    dry_run = bool(kwargs.get("dry_run", False))
    results: list[dict[str, Any]] = []
    for sid in ALL_SCENARIOS:
        res = run_scenario(sid, **kwargs)
        results.append(res)

    if dry_run:
        http_json("POST", f"{SPLUNK_URL}/api/scenarios/reset-all", {})
        print("\n=== DRY-RUN SUMMARY (ALL 6 SCENARIOS) ===")
        for r in results:
            print(f"  {r['scenario_id']:24s} raw_alerts={r['raw_alerts']:2d} -> selected={r['selected_alerts']:2d} (one_per_event={r['one_per_event']})")
        return None

    comb_dir = RESULTS_ROOT / f"ALL_SCENARIOS_{ablation}_{stamp}"
    comb_dir.mkdir(parents=True, exist_ok=True)
    (comb_dir / "combined_metrics.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    tot_tp = sum(int((r["overall"] or {}).get("tp") or 0) for r in results)
    tot_fp = sum(int((r["overall"] or {}).get("fp") or 0) for r in results)
    tot_tn = sum(int((r["overall"] or {}).get("tn") or 0) for r in results)
    tot_fn = sum(int((r["overall"] or {}).get("fn") or 0) for r in results)
    tot_n = tot_tp + tot_fp + tot_tn + tot_fn
    tot_prec = _safe_div(tot_tp, tot_tp + tot_fp)
    tot_rec = _safe_div(tot_tp, tot_tp + tot_fn)
    tot_f1 = _safe_div(2 * tot_tp, 2 * tot_tp + tot_fp + tot_fn)
    tot_spec = _safe_div(tot_tn, tot_tn + tot_fp)
    tot_fpr = _safe_div(tot_fp, tot_fp + tot_tn)
    tot_mcc = _compute_mcc(tot_tp, tot_fp, tot_tn, tot_fn)
    tot_wall = round(sum(float(r.get("wall_s") or 0.0) for r in results), 1)

    lines = [
        f"# VaultSOC 6-Domain Isolated Benchmark Summary (`{ablation}`)",
        "",
        f"- **Timestamp (UTC):** `{stamp}`",
        f"- **Model:** `{results[0].get('model') if results else 'unknown'}`",
        f"- **Total Wall Time:** `{tot_wall}s` (`{round(tot_wall / 60.0, 1)} min`)",
        "",
        "| Scenario | `n` (TP/FP/TN/FN) | Prec | Rec | F1 | Spec | FPR | MCC | Brier (Raw→Fin) | ECE (Raw→Fin) | Latency | Tokens |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |",
    ]
    for r in results:
        o = r["overall"] or {}
        eff = r["efficiency"] or {}
        lines.append(
            f"| `{r['scenario_id']}` | `{o.get('n', 0)}` ({o.get('tp', 0)}/{o.get('fp', 0)}/{o.get('tn', 0)}/{o.get('fn', 0)}) "
            f"| `{_fmt(o.get('precision'))}` | `{_fmt(o.get('recall'))}` | `{_fmt(o.get('f1'))}` "
            f"| `{_fmt(o.get('specificity'))}` | `{_fmt(o.get('fpr'))}` | `{_fmt(o.get('mcc'))}` "
            f"| `{_fmt(o.get('raw_brier'))}`→`{_fmt(o.get('final_brier'))}` "
            f"| `{_fmt(o.get('raw_ece'))}`→`{_fmt(o.get('final_ece'))}` "
            f"| `{_fmt(eff.get('mean_latency_ms'))}ms` | `{_fmt(eff.get('mean_tokens_per_llm_case'))}` |"
        )
    lines.append(
        f"| **Micro Total (All 6)** | **`{tot_n}` ({tot_tp}/{tot_fp}/{tot_tn}/{tot_fn})** "
        f"| **`{_fmt(tot_prec)}`** | **`{_fmt(tot_rec)}`** | **`{_fmt(tot_f1)}`** "
        f"| **`{_fmt(tot_spec)}`** | **`{_fmt(tot_fpr)}`** | **`{_fmt(tot_mcc)}`** | — | — | — | — |"
    )
    md = "\n".join(lines) + "\n"
    (comb_dir / "combined_summary.md").write_text(md, encoding="utf-8")
    print(f"\nSAVED COMBINED 6-DOMAIN REPORT -> {comb_dir / 'combined_summary.md'}")
    print(md)
    return comb_dir


def main() -> None:
    p = argparse.ArgumentParser(description="Run isolated VaultSOC research scenario(s) (SC01-SC06 or ALL).")
    p.add_argument("--scenario", required=True, help="Scenario ID (e.g. SC01_windows_endpoint, SC05_agentic_artex) or ALL")
    p.add_argument("--ablation", default="B3", choices=["B0", "B1", "B2", "B3"])
    p.add_argument("--model", default="", help="Optional Ollama model override (e.g. qwen2.5:3b, qwen2.5:1.5b)")
    p.add_argument("--max-alerts", type=int, default=0, help="Cap alerts per run (0 = all selected alerts)")
    p.add_argument("--runs", type=int, default=1, help="Number of repeated runs per scenario (e.g. 1, 3, or 5)")
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--auto-react", action="store_true")
    p.add_argument("--all-alerts", action="store_true", help="Forward every multi-rule alert instead of 1 per unique event_id")
    p.add_argument("--keep-existing", action="store_true", help="Do not clear prior cases/memory before starting")
    p.add_argument("--no-snapshot", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Activate scenario(s) and verify alert deduplication without calling LLM")
    args = p.parse_args()

    common_kwargs = dict(
        ablation=args.ablation,
        model_override=args.model,
        max_alerts=args.max_alerts,
        runs=args.runs,
        workers=args.workers,
        auto_react=args.auto_react,
        one_per_event=not args.all_alerts,
        clear_before=not args.keep_existing,
        save_snapshot=not args.no_snapshot,
        dry_run=args.dry_run,
    )
    if args.scenario.strip().upper() == "ALL":
        run_all_scenarios(**common_kwargs)
    else:
        run_scenario(args.scenario.strip(), **common_kwargs)


if __name__ == "__main__":
    main()
