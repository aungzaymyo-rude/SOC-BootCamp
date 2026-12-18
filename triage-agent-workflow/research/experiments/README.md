# VaultSOC Milestone 5 — Experiment Runbook

> **Read first:** See [EXPERIMENT_SCENARIOS.md](../EXPERIMENT_SCENARIOS.md) for the full **28-scenario isolated evaluation design**, architecture diagrams, per-scenario 8-step lifecycle, artifact folder contract (`research/results/<SC-ID>/`), and Paper §7 mapping. Never mix two scenarios in one run.

Run from `/workspaces/SOC-BootCamp/triage-agent-workflow/` with the Docker stack healthy (`:8000`, `:8020`, `:8089`).

> **Tip:** Keep `REPLAY_CACHE_MODE=record` on your first ablation pass (then `replay`) and `ENFORCE_PLAYBOOK_POLICY=true` for reproducible runs.

## 1. Build Stratified Ground-Truth Pack
```bash
python3 research/experiments/build_ground_truth.py \
  --per-domain 150 \
  --out benchmarks/ground_truth.json
```
*(Optional: pass `--extra-email path/to/spamassassin.csv` and `--extra-linux-benign path/to/linux_benign.jsonl`.)*

## 2. RQ1 / RQ2 / RQ4 — Calibration & Triage Ablation (`B0`–`B3`)
```bash
python3 research/experiments/run_ablation_b0_b3.py \
  --configs B0 B1 B2 B3 \
  --clear-before \
  --limit 100
```
Output: `research/results/ablation_b0_b3.json` (plus saved UI snapshots in the **Research** tab).

## 3. RQ3 — Adversarial IPI & Spoofing Suite (`S0`–`S3`, 48 cases)
```bash
python3 research/experiments/run_security_s0_s3.py --mode S3
```
Output: `research/results/security_s0_s3.json`.

## 4. RQ3 — MINJA Memory Poisoning (`M0` vs `M1` vs `M2`)
```bash
python3 research/experiments/run_minja_m0_m2.py --n-poison 40 --n-clean 10
```
Output: `research/results/minja_m0_m2.json`.

## 5. RQ5 — Systems Concurrency, Tokens, VT Cache & N3 Dry-Run
```bash
python3 research/experiments/run_systems_sweep.py --workers 1 2 5 10 20 --batch 20
```
Output: `research/results/systems_sweep.json`.

## 6. Generate Figures, LaTeX Tables & ATT&CK Navigator Layer
```bash
python3 research/experiments/generate_figures.py
```
Outputs in `research/figures/`: `attack_navigator_layer.json`, `summary_tables.tex`, and PNG charts (install `matplotlib` for PNGs).
