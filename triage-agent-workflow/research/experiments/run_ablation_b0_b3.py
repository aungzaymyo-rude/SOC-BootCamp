#!/usr/bin/env python3
"""Run RQ1 / RQ2 / RQ4 ablation experiments (B0, B1, B2, B3) against VaultSOC.

Uses `POST /api/config/ablation` to switch B0..B3 without restarting containers,
sends each alert from `benchmarks/ground_truth.json` to `POST /triage`, attaches
its ground-truth label via `POST /api/research/ground-truth`, saves a snapshot,
and computes paired McNemar's test (B3 vs B0) + bootstrap 95% CIs.

Usage (when ready to run):
  python3 research/experiments/run_ablation_b0_b3.py --configs B0 B1 B2 B3 --limit 50
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research_monitor import bootstrap_ci, mcnemar_test  # noqa: E402


def _req(url: str, method: str = "GET", body: Any = None, token: str = "", timeout: int = 120) -> Dict[str, Any]:
    hdrs = {"Content-Type": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def run_config(base_url: str, cfg: str, alerts: List[Dict[str, Any]], token: str, clear_before: bool) -> Dict[str, Any]:
    _req(f"{base_url}/api/config/ablation", "POST", {"ablation": cfg, "memory_mode": "M2"}, token)
    if clear_before:
        _req(f"{base_url}/cases?scope=all&include_memory=false", "DELETE", None, token)

    per_alert: List[Dict[str, Any]] = []
    for i, item in enumerate(alerts):
        payload = {
            "datasource": item.get("datasource", "sysmon"),
            "timestamp": item.get("timestamp"),
            "rule_name": item.get("rule_name"),
            "details": item.get("details") or {},
        }
        try:
            case = _req(f"{base_url}/triage", "POST", payload, token)
            cid = case["case_id"]
            _req(f"{base_url}/api/research/ground-truth", "POST", {
                "case_id": cid,
                "label": item["ground_truth"],
                "source": "dataset_label",
                "notes": f"ablation:{cfg}:{item.get('id', i)}",
                "labeled_by": "run_ablation_b0_b3",
            }, token)
            sr = case.get("structured_result") or {}
            cd = case.get("confidence_detail") or sr.get("confidence_detail") or {}
            pred_mal = str(cd.get("scale") or "").upper() != "BENIGN"
            gt_mal = item["ground_truth"] == "TP_MALICIOUS"
            per_alert.append({
                "id": item.get("id", str(i)),
                "case_id": cid,
                "domain": item.get("domain", "other"),
                "gt_mal": gt_mal,
                "pred_mal": pred_mal,
                "correct": pred_mal == gt_mal,
                "raw_conf": cd.get("raw_confidence"),
                "final_conf": cd.get("confidence"),
                "capped": bool(cd.get("capped")),
                "model_used": case.get("model_used"),
                "duration_ms": case.get("duration_ms"),
            })
        except (urllib.error.URLError, Exception) as exc:
            per_alert.append({"id": item.get("id", str(i)), "error": str(exc)[:200], "correct": False})
        if (i + 1) % 10 == 0 or (i + 1) == len(alerts):
            print(f"[{cfg}] {i+1}/{len(alerts)} processed")

    metrics = _req(f"{base_url}/api/research/metrics?source=dataset_label", "GET", None, token)
    _req(f"{base_url}/api/research/snapshots", "POST", {"tag": f"ablation-{cfg}", "source": "dataset_label"}, token)
    valid = [r for r in per_alert if "error" not in r]
    acc_ci = bootstrap_ci(valid, lambda s: sum(1 for x in s if x["correct"]) / len(s) if s else None)
    return {"config": cfg, "metrics": {k: v for k, v in metrics.items() if k != "cases"}, "acc_ci_95": acc_ci, "per_alert": per_alert}


def main() -> None:
    ap = argparse.ArgumentParser(description="Run VaultSOC B0-B3 calibration & triage ablation.")
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--token", default="", help="Optional TRIAGE_REVIEW_TOKEN.")
    ap.add_argument("--ground-truth", type=Path, default=ROOT / "benchmarks" / "ground_truth.json")
    ap.add_argument("--configs", nargs="+", default=["B0", "B1", "B2", "B3"])
    ap.add_argument("--limit", type=int, default=0, help="0 = all alerts.")
    ap.add_argument("--clear-before", action="store_true", help="Delete cases before each config run.")
    ap.add_argument("--out", type=Path, default=ROOT / "research" / "results" / "ablation_b0_b3.json")
    args = ap.parse_args()

    gt = json.loads(args.ground_truth.read_text(encoding="utf-8"))
    alerts = gt["alerts"][:args.limit] if args.limit > 0 else gt["alerts"]
    results: Dict[str, Any] = {}
    for cfg in args.configs:
        results[cfg] = run_config(args.base_url.rstrip("/"), cfg, alerts, args.token, args.clear_before)

    # Restore B3 default
    _req(f"{args.base_url.rstrip('/')}/api/config/ablation", "POST", {"ablation": "B3", "memory_mode": "M2"}, args.token)

    mcnemar = {}
    if "B0" in results and "B3" in results:
        a = [r.get("correct", False) for r in results["B3"]["per_alert"]]
        b = [r.get("correct", False) for r in results["B0"]["per_alert"]]
        mcnemar["B3_vs_B0"] = mcnemar_test(a, b)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"total_alerts": len(alerts), "mcnemar": mcnemar, "runs": results}, indent=2), encoding="utf-8")
    print(f"Saved ablation results to {args.out}")


if __name__ == "__main__":
    main()
