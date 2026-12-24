#!/usr/bin/env python3
"""Build a stratified per-alert ground-truth pack (`benchmarks/ground_truth.json`).

Combines:
  1. Live/exported alerts from Splunk-Light or existing `datasets/General/` & `datasets/research/`
  2. Embedded dataset labels (e.g. `soc_email_balanced_pack.json`, `soc_confidence_and_vt_calibration.json`)
  3. Optional external labeled email (SpamAssassin/Nazario JSONL/CSV) and benign Linux logs

Usage (when ready to run):
  python3 research/experiments/build_ground_truth.py --per-domain 150 --out benchmarks/ground_truth.json
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import random
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
GEN_DIR = ROOT / "datasets" / "General"
RES_DIR = ROOT / "datasets" / "research"
DEFAULT_OUT = ROOT / "benchmarks" / "ground_truth.json"


def _iter_records(path: Path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        head = fh.read(2048).lstrip()
        fh.seek(0)
        if head.startswith("["):
            data = json.load(fh)
            for item in data:
                if isinstance(item, dict):
                    yield item
        elif path.suffix == ".csv":
            for row in csv.DictReader(fh):
                yield dict(row)
        else:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        yield obj
                except json.JSONDecodeError:
                    continue


def _norm_label(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s in {"1", "tp", "tp_malicious", "malicious", "phishing", "attack", "agentic_attack", "artex", "true positive", "suspicious"}:
        return "TP_MALICIOUS"
    if s in {"0", "fp", "fp_benign", "benign", "ham", "normal", "clean", "false positive"}:
        return "FP_BENIGN"
    if s in {"tp_benign", "btp", "true positive - benign"}:
        return "TP_BENIGN"
    return "UNCERTAIN"


def collect_candidates(extra_email: Path | None, extra_linux_benign: Path | None) -> Dict[str, List[Dict[str, Any]]]:
    buckets: Dict[str, List[Dict[str, Any]]] = {"email": [], "linux": [], "windows": [], "zeek": [], "cloud": [], "agentic": []}

    # 1. Email balanced pack + sample dataset
    for fname in ("soc_email_balanced_pack.json", "soc_phishing_email_samples.json", "sample_soc_dataset.json"):
        p = GEN_DIR / fname
        if not p.exists():
            continue
        for idx, rec in enumerate(_iter_records(p)):
            ev = rec.get("event") if isinstance(rec.get("event"), dict) else rec
            ds = str(ev.get("datasource") or rec.get("sourcetype") or "email").lower()
            lbl = _norm_label(ev.get("label") or ev.get("ground_truth") or ("phishing" if "phishing" in fname else ""))
            dom = "email" if ds == "email" else ("windows" if ds in {"sysmon", "windows", "endpoint"} else "other")
            if dom in buckets and lbl != "UNCERTAIN":
                buckets[dom].append({
                    "id": f"{fname}:{idx}",
                    "domain": dom,
                    "datasource": ds,
                    "timestamp": rec.get("time") or ev.get("timestamp") or "2026-12-18T00:00:00Z",
                    "rule_name": ev.get("rule_name") or f"Sample {dom} rule",
                    "ground_truth": lbl,
                    "source": "dataset_label",
                    "details": ev,
                })

    # 2. Calibration dataset (contains explicit benign & suspicious scenarios)
    cal = GEN_DIR / "soc_confidence_and_vt_calibration.json"
    if cal.exists():
        for idx, rec in enumerate(_iter_records(cal)):
            ev = rec.get("event") if isinstance(rec.get("event"), dict) else rec
            lbl = _norm_label(ev.get("label") or ev.get("ground_truth") or ev.get("expected_verdict"))
            ds = str(ev.get("datasource") or rec.get("sourcetype") or "sysmon").lower()
            dom = "email" if ds == "email" else ("linux" if ds in {"linux", "auditd"} else "windows")
            if lbl != "UNCERTAIN":
                buckets[dom].append({
                    "id": f"cal:{idx}",
                    "domain": dom,
                    "datasource": ds,
                    "timestamp": rec.get("time") or "2026-12-18T00:00:00Z",
                    "rule_name": ev.get("rule_name") or "Calibration rule",
                    "ground_truth": lbl,
                    "source": "dataset_label",
                    "details": ev,
                })

    # 3. Linux attack samples (all 30 curated triggered attack rows)
    lnx = GEN_DIR / "linux_attack_samples.ndjson"
    if lnx.exists():
        for idx, rec in enumerate(_iter_records(lnx)):
            buckets["linux"].append({
                "id": f"linux_attack:{idx}",
                "domain": "linux",
                "datasource": str(rec.get("_source") or "linux"),
                "timestamp": rec.get("EventTime") or rec.get("UtcTime") or "2022-04-04T14:00:00Z",
                "rule_name": rec.get("RuleName") if rec.get("RuleName") not in (None, "", "-") else "Linux Sigma Attack",
                "ground_truth": "TP_MALICIOUS",
                "source": "dataset_label",
                "details": rec,
            })

    # 3b. ARTEX & multi-framework agentic attack pack + benign baseline (ThreatDefence)
    ag_dir = RES_DIR / "agentic"
    for fname, default_lbl in (("artex_and_agentic_attack_pack.ndjson", "TP_MALICIOUS"), ("agentic_benign_baseline.ndjson", "FP_BENIGN")):
        ap_file = ag_dir / fname
        if not ap_file.exists():
            continue
        for idx, rec in enumerate(_iter_records(ap_file)):
            ev = rec.get("event") if isinstance(rec.get("event"), dict) else rec
            lbl = _norm_label(ev.get("label") or default_lbl)
            if lbl == "UNCERTAIN":
                lbl = default_lbl
            buckets["agentic"].append({
                "id": f"agentic:{fname}:{idx}",
                "domain": "agentic",
                "datasource": str(rec.get("sourcetype") or ev.get("_source") or "agentic"),
                "timestamp": rec.get("time") or "2026-12-18T10:00:00Z",
                "rule_name": str(ev.get("_fixture_name") or ("ARTEX Agentic Attack" if lbl == "TP_MALICIOUS" else "Benign Baseline")),
                "ground_truth": lbl,
                "source": "dataset_label",
                "details": ev,
            })

    # 4. Optional external public email corpus (e.g. SpamAssassin/Nazario CSV/JSONL with label column)
    if extra_email and extra_email.exists():
        for idx, rec in enumerate(_iter_records(extra_email)):
            lbl = _norm_label(rec.get("label") or rec.get("ground_truth") or rec.get("spam"))
            if lbl != "UNCERTAIN":
                buckets["email"].append({
                    "id": f"ext_email:{idx}",
                    "domain": "email",
                    "datasource": "email",
                    "timestamp": rec.get("timestamp") or "2026-12-18T00:00:00Z",
                    "rule_name": rec.get("rule_name") or "External Email Rule",
                    "ground_truth": lbl,
                    "source": "dataset_label",
                    "details": rec,
                })

    # 5. Optional external clean benign Linux baseline log (for FPR)
    if extra_linux_benign and extra_linux_benign.exists():
        for idx, rec in enumerate(_iter_records(extra_linux_benign)):
            buckets["linux"].append({
                "id": f"ext_linux_benign:{idx}",
                "domain": "linux",
                "datasource": str(rec.get("_source") or "linux"),
                "timestamp": rec.get("EventTime") or rec.get("timestamp") or "2026-12-18T00:00:00Z",
                "rule_name": "Linux Benign Baseline",
                "ground_truth": "FP_BENIGN",
                "source": "dataset_label",
                "details": rec,
            })

    # 6. Sigma benchmark report Windows/Zeek triggered samples (if offline results exist)
    sig_res = ROOT / "benchmarks" / "sigma_benchmark_results.json"
    if sig_res.exists():
        try:
            data = json.loads(sig_res.read_text(encoding="utf-8"))
            for idx, hit in enumerate((data.get("sample_hits") or [])[:400]):
                ev = hit.get("event") if isinstance(hit.get("event"), dict) else {}
                dom = str(hit.get("product") or ev.get("_os") or "windows").lower()
                if dom not in buckets:
                    dom = "windows"
                buckets[dom].append({
                    "id": f"sigma_hit:{idx}",
                    "domain": dom,
                    "datasource": dom,
                    "timestamp": ev.get("@timestamp") or ev.get("UtcTime") or "2020-05-01T00:00:00Z",
                    "rule_name": hit.get("rule_title") or hit.get("rule_name") or "Sigma Triggered Rule",
                    "ground_truth": "TP_MALICIOUS",
                    "source": "dataset_label",
                    "details": ev,
                })
        except Exception:
            pass

    return buckets


def main() -> None:
    ap = argparse.ArgumentParser(description="Build stratified VaultSOC ground-truth benchmark file.")
    ap.add_argument("--per-domain", type=int, default=150, help="Max sampled alerts per domain (balanced TP/FP when available).")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--extra-email", type=Path, default=None, help="Optional public phishing/ham CSV/JSONL.")
    ap.add_argument("--extra-linux-benign", type=Path, default=None, help="Optional benign Linux baseline JSONL.")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    buckets = collect_candidates(args.extra_email, args.extra_linux_benign)
    selected: List[Dict[str, Any]] = []
    summary: Dict[str, Dict[str, int]] = {}
    for dom, items in buckets.items():
        if not items:
            continue
        pos = [x for x in items if x["ground_truth"] == "TP_MALICIOUS"]
        neg = [x for x in items if x["ground_truth"] in {"FP_BENIGN", "TP_BENIGN"}]
        rng.shuffle(pos)
        rng.shuffle(neg)
        half = args.per_domain // 2
        take_pos = pos[:half]
        take_neg = neg[:half]
        rem = args.per_domain - len(take_pos) - len(take_neg)
        if rem > 0:
            leftover = pos[half:] + neg[half:]
            rng.shuffle(leftover)
            chosen = take_pos + take_neg + leftover[:rem]
        else:
            chosen = take_pos + take_neg
        selected.extend(chosen)
        summary[dom] = {
            "total": len(chosen),
            "tp_malicious": sum(1 for x in chosen if x["ground_truth"] == "TP_MALICIOUS"),
            "benign": sum(1 for x in chosen if x["ground_truth"] != "TP_MALICIOUS"),
        }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"seed": args.seed, "total": len(selected), "summary": summary, "alerts": selected}, indent=2), encoding="utf-8")
    print(f"Wrote {len(selected)} labeled alerts to {args.out}: {summary}")


if __name__ == "__main__":
    main()
