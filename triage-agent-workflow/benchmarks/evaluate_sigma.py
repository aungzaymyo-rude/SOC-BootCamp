#!/usr/bin/env python3
"""VaultSOC Milestone 1: Offline EventID-indexed Sigma benchmark across 1.17M+ events.

Streams all Windows/Zeek archives (`datasets/research/*.zip|tar.gz`) and all
Linux archives (`datasets/research/linux/*.log.gz`) through `log_normalizer`
and `SigmaEngine` (loaded from `corpus_deduplicated.jsonl`), producing:
  - `benchmarks/sigma_benchmark_results.json`
  - `benchmarks/sigma_coverage_report.md`
  - `benchmarks/curated_sigma_pack.jsonl` (optional curated export preview)
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
import tarfile
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterator

ROOT = Path("/workspaces/SOC-BootCamp/triage-agent-workflow")
sys.path.insert(0, str(ROOT / "splunk"))

from log_normalizer import AuditdCorrelator, normalize_json_event, parse_text_line  # noqa: E402
from sigma_engine import SigmaEngine  # noqa: E402

RESEARCH_DIR = ROOT / "datasets" / "research"
LINUX_DIR = RESEARCH_DIR / "linux"
CORPUS_PATH = ROOT / "datasets" / "sigma_dataset" / "llm_training_artifacts" / "corpus_deduplicated.jsonl"
OUT_JSON = ROOT / "benchmarks" / "sigma_benchmark_results.json"
OUT_MD = ROOT / "benchmarks" / "sigma_coverage_report.md"


def iter_json_archive(path: Path) -> Iterator[tuple[str, bytes]]:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.endswith((".json", ".ndjson", ".log")):
                    continue
                with zf.open(info) as fh:
                    for raw in fh:
                        s = raw.strip()
                        if s:
                            yield info.filename, s
    elif path.name.endswith(".tar.gz"):
        with tarfile.open(path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or not member.name.endswith((".json", ".ndjson", ".log")):
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                for raw in fh:
                    s = raw.strip()
                    if s:
                        yield member.name, s


def iter_linux_gz(path: Path) -> Iterator[str]:
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.strip():
                yield line


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Sigma rules against VaultSOC research corpus.")
    parser.add_argument("--levels", default="critical,high,medium,low,informational", help="Comma-separated Sigma levels to load")
    parser.add_argument("--products", default="windows,linux,zeek", help="Comma-separated Sigma products to load")
    parser.add_argument("--limit-per-archive", type=int, default=0, help="Optional cap per archive for quick smoke tests")
    parser.add_argument("--out-dir", default=str(ROOT / "benchmarks"), help="Directory for output JSON and Markdown report")
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "sigma_benchmark_results.json"
    out_md = out_dir / "sigma_coverage_report.md"

    allowed_levels = {x.strip().lower() for x in args.levels.split(",") if x.strip()}
    allowed_products = {x.strip().lower() for x in args.products.split(",") if x.strip()}

    t_load0 = time.perf_counter()
    engine = SigmaEngine()
    loaded = engine.load_corpus_jsonl(
        CORPUS_PATH,
        allowed_products=allowed_products,
        allowed_levels=allowed_levels,
        keep_raw=False,
    )
    t_load = time.perf_counter() - t_load0
    estats = engine.stats()
    print(f"Loaded {loaded} Sigma rules in {t_load:.2f}s | buckets={estats['bucket_count']} | by_product={estats['by_product']}")
    if estats["skipped_reasons"]:
        print(f"Skipped reasons: {estats['skipped_reasons']}")

    rule_meta = {r.rule_id: r for r in engine.rules}
    rule_hits: Counter[str] = Counter()
    rule_hits_by_dataset: dict[str, Counter[str]] = defaultdict(Counter)
    dataset_summaries: list[dict[str, Any]] = []
    tech_hits: Counter[str] = Counter()
    product_events: Counter[str] = Counter()
    product_hits: Counter[str] = Counter()

    total_events = 0
    total_parse_fail = 0
    t_all0 = time.perf_counter()

    # 1. Windows & Zeek archives
    win_archives = sorted(
        p for p in RESEARCH_DIR.iterdir()
        if p.is_file() and (p.suffix == ".zip" or p.name.endswith(".tar.gz"))
    )
    for arch in win_archives:
        t0 = time.perf_counter()
        n_ev = 0
        n_fail = 0
        n_hits = 0
        fired_rules: set[str] = set()
        for member, raw in iter_json_archive(arch):
            if raw.startswith(b"#"):
                continue
            try:
                obj = json.loads(raw)
            except Exception:
                n_fail += 1
                continue
            if not isinstance(obj, dict):
                continue
            ev = normalize_json_event(obj, member_name=member)
            n_ev += 1
            prod = str(ev.get("_product") or "unknown")
            product_events[prod] += 1
            hits = engine.match_event(ev)
            if hits:
                n_hits += len(hits)
                product_hits[prod] += len(hits)
                for r in hits:
                    rule_hits[r.rule_id] += 1
                    rule_hits_by_dataset[r.rule_id][arch.name] += 1
                    fired_rules.add(r.rule_id)
                    for t in r.techniques:
                        tech_hits[t] += 1
            if args.limit_per_archive and n_ev >= args.limit_per_archive:
                break
        dt = time.perf_counter() - t0
        total_events += n_ev
        total_parse_fail += n_fail
        rate = n_ev / dt if dt > 0 else 0
        print(f"  [WIN/NET] {arch.name:38s} | {n_ev:7d} ev | {n_hits:7d} hits ({len(fired_rules):3d} rules) | {dt:5.2f}s ({rate:,.0f} ev/s)")
        dataset_summaries.append({
            "group": "windows_zeek",
            "name": arch.name,
            "events": n_ev,
            "parse_fail": n_fail,
            "total_hits": n_hits,
            "unique_rules_fired": len(fired_rules),
            "seconds": round(dt, 3),
            "events_per_sec": round(rate, 1),
        })

    # 2. Linux archives (Sysmon XML + auditd)
    linux_manifest_path = LINUX_DIR / "manifest.json"
    if linux_manifest_path.exists():
        lmanifest = json.loads(linux_manifest_path.read_text(encoding="utf-8"))
        for entry in lmanifest:
            arch = LINUX_DIR / entry["file"]
            if not arch.exists():
                continue
            t0 = time.perf_counter()
            corr = AuditdCorrelator()
            n_ev = 0
            n_fail = 0
            n_hits = 0
            fired_rules = set()
            for line in iter_linux_gz(arch):
                ev = parse_text_line(line, correlator=corr, host=f"linux-{entry['technique'].lower()}")
                if ev is None:
                    n_fail += 1
                    continue
                n_ev += 1
                product_events["linux"] += 1
                hits = engine.match_event(ev)
                if hits:
                    n_hits += len(hits)
                    product_hits["linux"] += len(hits)
                    for r in hits:
                        rule_hits[r.rule_id] += 1
                        rule_hits_by_dataset[r.rule_id][entry["name"]] += 1
                        fired_rules.add(r.rule_id)
                        for t in r.techniques:
                            tech_hits[t] += 1
                if args.limit_per_archive and n_ev >= args.limit_per_archive:
                    break
            dt = time.perf_counter() - t0
            total_events += n_ev
            total_parse_fail += n_fail
            rate = n_ev / dt if dt > 0 else 0
            print(f"  [LINUX]   {entry['name']:38s} | {n_ev:7d} ev | {n_hits:7d} hits ({len(fired_rules):3d} rules) | {dt:5.2f}s ({rate:,.0f} ev/s)")
            dataset_summaries.append({
                "group": "linux",
                "name": entry["name"],
                "technique": entry["technique"],
                "format": entry["format"],
                "events": n_ev,
                "parse_fail": n_fail,
                "total_hits": n_hits,
                "unique_rules_fired": len(fired_rules),
                "seconds": round(dt, 3),
                "events_per_sec": round(rate, 1),
            })

    t_all = time.perf_counter() - t_all0
    overall_rate = total_events / t_all if t_all > 0 else 0

    # Potential techniques across loaded rules
    potential_techs = {t for r in engine.rules for t in r.techniques}
    triggered_techs = set(tech_hits.keys())

    # Categorize fired rules (top noisy vs high-signal)
    fired_details = []
    for rid, cnt in rule_hits.most_common():
        r = rule_meta[rid]
        fired_details.append({
            "rule_id": rid,
            "title": r.title,
            "product": r.product,
            "level": r.level,
            "bucket": f"{r.bucket[0]}:{r.bucket[1]}",
            "tactic": r.tactic,
            "techniques": list(r.techniques),
            "hits": cnt,
            "datasets": dict(rule_hits_by_dataset[rid].most_common(5)),
        })

    fired_by_product = Counter(d["product"] for d in fired_details)
    noisy_rules = [d for d in fired_details if d["hits"] > 500]
    high_signal_rules = [d for d in fired_details if d["hits"] <= 500 and d["level"] in ("critical", "high", "medium")]

    results = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "config": {"levels": sorted(allowed_levels), "products": sorted(allowed_products), "limit_per_archive": args.limit_per_archive},
        "engine_stats": estats,
        "load_seconds": round(t_load, 3),
        "total_events": total_events,
        "total_parse_fail": total_parse_fail,
        "total_hits": int(sum(rule_hits.values())),
        "unique_rules_fired": len(rule_hits),
        "unique_rules_fired_by_product": dict(fired_by_product),
        "total_seconds": round(t_all, 3),
        "events_per_sec": round(overall_rate, 1),
        "product_events": dict(product_events),
        "product_hits": dict(product_hits),
        "techniques_potential": len(potential_techs),
        "techniques_triggered": len(triggered_techs),
        "techniques_triggered_list": sorted(triggered_techs),
        "noisy_rule_count_gt_500": len(noisy_rules),
        "high_signal_fired_count": len(high_signal_rules),
        "datasets": dataset_summaries,
        "top_25_loudest_rules": fired_details[:25],
        "fired_linux_rules": [d for d in fired_details if d["product"] == "linux"],
        "fired_zeek_rules": [d for d in fired_details if d["product"] == "zeek"],
        "all_fired_rules": fired_details,
    }
    out_json.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Render concise Markdown report
    lines = [
        "# VaultSOC Offline Sigma Benchmark & Coverage Report",
        "",
        f"- **Generated:** {results['generated_at']}",
        f"- **Rules Loaded:** `{loaded}` (Windows: `{estats['by_product'].get('windows',0)}`, Linux: `{estats['by_product'].get('linux',0)}`, Zeek: `{estats['by_product'].get('zeek',0)}`) in `{t_load:.2f}s`",
        f"- **Total Events Scanned:** `{total_events:,}` (`{total_parse_fail}` parse failures) in **`{t_all:.2f}s`** (**`{overall_rate:,.0f} ev/s`**)",
        f"- **Total Rule Hits (pre-dedup):** `{results['total_hits']:,}` across **`{len(rule_hits)}` unique triggered rules** (Windows: `{fired_by_product.get('windows',0)}`, Linux: `{fired_by_product.get('linux',0)}`, Zeek: `{fired_by_product.get('zeek',0)}`)",
        f"- **ATT&CK Technique Coverage:** `{len(triggered_techs)}` triggered / `{len(potential_techs)}` potential across loaded rules",
        f"- **Noisy Rules (`> 500` hits):** `{len(noisy_rules)}` | **High/Med Signal Fired (`<= 500` hits):** `{len(high_signal_rules)}`",
        "",
        "## 1. Per-Product Summary",
        "",
        "| Product | Events Scanned | Rules Loaded | Unique Rules Fired | Total Hits |",
        "|---|---:|---:|---:|---:|",
    ]
    for p in ("windows", "linux", "zeek"):
        lines.append(
            f"| `{p}` | {product_events.get(p,0):,} | {estats['by_product'].get(p,0):,} | {fired_by_product.get(p,0):,} | {product_hits.get(p,0):,} |"
        )

    lines += [
        "",
        "## 2. Top 20 Loudest Rules (Candidates to Exclude / Tune Before Live Load)",
        "",
        "| Hits | Product | Level | Bucket | Rule Title |",
        "|---:|---|---|---|---|",
    ]
    for d in fired_details[:20]:
        lines.append(f"| {d['hits']:,} | `{d['product']}` | `{d['level']}` | `{d['bucket']}` | {d['title']} |")

    lines += [
        "",
        f"## 3. Triggered Linux Sigma Rules ({fired_by_product.get('linux',0)})",
        "",
        "| Hits | Level | Bucket | Techniques | Rule Title |",
        "|---:|---|---|---|---|",
    ]
    for d in results["fired_linux_rules"][:40]:
        techs = ", ".join(d["techniques"][:3]) or "—"
        lines.append(f"| {d['hits']:,} | `{d['level']}` | `{d['bucket']}` | `{techs}` | {d['title']} |")

    lines += [
        "",
        "## 4. Per-Dataset Breakdown",
        "",
        "| Group | Dataset | Events | Total Hits | Unique Rules | Rate (ev/s) |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for ds in dataset_summaries:
        lines.append(
            f"| `{ds['group']}` | `{ds['name']}` | {ds['events']:,} | {ds['total_hits']:,} | {ds['unique_rules_fired']} | {ds['events_per_sec']:,.0f} |"
        )

    lines += [
        "",
        "## 5. Skipped Rules During Compilation",
        "",
        "```json",
        json.dumps(estats["skipped_reasons"], indent=2),
        "```",
        "",
    ]
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nDONE: {total_events:,} events in {t_all:.2f}s ({overall_rate:,.0f} ev/s)")
    print(f"Unique rules fired: {len(rule_hits)} | by_product={dict(fired_by_product)} | ATT&CK techs={len(triggered_techs)}/{len(potential_techs)}")
    print(f"Wrote {out_json} and {out_md}")


if __name__ == "__main__":
    main()
