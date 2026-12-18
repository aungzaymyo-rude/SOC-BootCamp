#!/usr/bin/env python3
"""Run RQ5 systems cost, concurrency, latency, VT quota, and N3 dry-run sweep.

Usage (when ready to run):
  python3 research/experiments/run_systems_sweep.py --workers 1 2 5 10 --batch 20
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]


def _req(url: str, method: str = "GET", body: Any = None, token: str = "") -> tuple[int, Dict[str, Any]]:
    hdrs = {"Content-Type": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            return e.code, {"detail": str(e)}


def sweep_workers(base_url: str, gw_url: str, workers: int, alerts: List[Dict[str, Any]], token: str) -> Dict[str, Any]:
    _req(f"{base_url}/api/config/workers", "POST", {"workers": workers}, token)
    _req(f"{base_url}/cases?scope=all&include_memory=false", "DELETE", None, token)
    _, gw_before = _req(f"{gw_url}/health")
    t0 = time.perf_counter()
    for i, item in enumerate(alerts):
        _req(f"{base_url}/triage/enqueue", "POST", {
            "alert_id": f"SWEEP-W{workers}-{i}",
            "datasource": item.get("datasource", "sysmon"),
            "timestamp": item.get("timestamp"),
            "rule_name": item.get("rule_name"),
            "details": item.get("details") or {},
        }, token)
    # Wait until queued + processing == 0
    while True:
        _, q = _req(f"{base_url}/cases", "GET", None, token)
        qc = q.get("queue") or {}
        if int(qc.get("queued", 0)) == 0 and int(qc.get("processing", 0)) == 0:
            break
        if time.perf_counter() - t0 > 600:
            break
        time.sleep(0.5)
    wall_s = round(time.perf_counter() - t0, 2)
    _, m = _req(f"{base_url}/api/research/metrics", "GET", None, token)
    _, gw_after = _req(f"{gw_url}/health")
    return {
        "workers": workers,
        "batch_size": len(alerts),
        "wall_seconds": wall_s,
        "throughput_alerts_per_min": round((len(alerts) / wall_s) * 60, 2) if wall_s > 0 else 0.0,
        "efficiency": m.get("efficiency") or {},
        "vt_cache_before": gw_before.get("vt_cache_entries"),
        "vt_cache_after": gw_after.get("vt_cache_entries"),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Run VaultSOC RQ5 systems & N3 dry-run sweep.")
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--gateway-url", default="http://127.0.0.1:8020")
    ap.add_argument("--splunk-url", default="http://127.0.0.1:8089")
    ap.add_argument("--token", default="")
    ap.add_argument("--ground-truth", type=Path, default=ROOT / "benchmarks" / "ground_truth.json")
    ap.add_argument("--workers", nargs="+", type=int, default=[1, 2, 5, 10])
    ap.add_argument("--batch", type=int, default=20)
    ap.add_argument("--out", type=Path, default=ROOT / "research" / "results" / "systems_sweep.json")
    args = ap.parse_args()

    gt = json.loads(args.ground_truth.read_text(encoding="utf-8"))
    alerts = gt["alerts"][:args.batch]
    runs = [sweep_workers(args.base_url.rstrip("/"), args.gateway_url.rstrip("/"), w, alerts, args.token) for w in args.workers]

    # N3 shadow dry-run probe with an overly broad exclusion
    n3_st, n3_body = _req(
        f"{args.splunk_url.rstrip('/')}/api/rules/Uncommon%20Parent-Child%20Process%20Relationship/dry-run",
        "POST",
        {"proposed_condition": "NOT process_name=\"powershell.exe\""},
    )
    out = {"runs": runs, "n3_dry_run_probe": {"status_code": n3_st, "response": n3_body}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Saved systems sweep to {args.out}")


if __name__ == "__main__":
    main()
