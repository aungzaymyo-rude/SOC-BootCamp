# VaultSOC 3.5-Hour Dual-Codespace Research Execution Plan

> Designed to fit safely inside GitHub Codespaces' **240-minute (4h) maximum idle timeout** with a **30–45 minute safety buffer** per session, **zero database corruption**, and **complete per-scenario artifact preservation** across both Codespaces.

---

## 1. Dual-Codespace Architecture & Roles

| Role | Codespace A — **VaultSOC Platform** (`SOC-BootCamp`) | Codespace B — **LLM & Observability Host** (`expert-waddle`) |
| --- | --- | --- |
| **Services** | `splunk-light` (`:8089`), `tool-gateway` (`:8020`), `triage-agent` (`:8000`), `phishtool`, `redis` | Ollama (`:11434`, `qwen2.5:3b`), Langfuse v2 (`:3000`), Netdata (`:19999`) |
| **Idle Timeout Setting** | `240m` (GitHub Settings → Codespaces) | `240m` (GitHub Settings → Codespaces) |
| **Ports Visibility** | Internal localhost (`:8089`, `:8020`, `:8000`) | **Must be Public:** `11434` (Ollama) & `3000` (Langfuse) |
| **Persistence / Safety** | SQLite WAL on Docker named volumes + `research/results/` on git workspace | Langfuse Postgres volume + cap `/tmp/ollama.log` & check `df -h >= 8 GB` free |
| **Runner Protection** | Always execute inside `tmux` (`tee` to log file) | Start all 3 services via `~/llm-host.sh start` (detached `setsid`/Docker) |

---

## 2. Standard 3h 30m Session Timeline (Fits Safely Inside 4h Limit)

Based on measured CPU Ollama latency (`~63s`/alert avg on `qwen2.5:3b`, `workers=1`, `--one-per-event` = **`24` unique balanced cases per scenario**: `16 TP + 8 Benign-FP`):

| Time Window | Duration | Codespace B (`expert-waddle`) Actions | Codespace A (`SOC-BootCamp`) Actions |
| --- | ---: | --- | --- |
| **00:00 – 00:10** | `10 min` | Wake Codespace → `df -h` (`>=8 GB` free) → truncate `/tmp/ollama.log` → `~/llm-host.sh start` → set ports `11434` & `3000` **Public** | Verify `docker compose ps` (all 5 healthy) → curl remote `:11434/v1/models` & `:3000/api/public/health` → open `tmux new -s exp` |
| **00:10 – 02:55** | `~2h 45m` | Monitor Netdata (`:19999`) CPU/RAM & Langfuse (`:3000`) live traces; keep tab awake | Run **`6` scenarios (`144` balanced cases, `~25–27 min` each)** sequentially in `tmux` |
| **02:55 – 03:15** | `20 min` | Export/screenshot Langfuse trace latency & Netdata resource utilization charts for paper | Inspect `ALL_SCENARIOS_<ablation>_<ts>/combined_summary.md`, confirm `LLM Coverage >= 95%`, verify `TP/FP/TN/FN` & `Brier/ECE` |
| **03:15 – 03:30** | `15 min` | Clean stop: `~/llm-host.sh stop` (or leave Docker clean) → **Stop Codespace** in GitHub UI to save core-hours | `POST /api/scenarios/reset-all` → verify files in `research/results/` → `git add research/results/ && git commit` → **Stop Codespace** |

> **Hard Safety Rule:** Never start a new 25-minute scenario past **`03:10`** elapsed in a session. Because every scenario writes its own complete folder immediately upon finishing, stopping cleanly after Scenario 5 or 6 loses **zero** work.

---

## 3. Master Multi-Session Research Campaign (5 Sessions × ≤ 3h 30m)

Each session produces a complete, self-contained paper table across all 6 isolated domains (`SC01`–`SC06`, `1,145` zero-overlap rules, `144` balanced alert cases = `96 TP + 48 Benign-FP`):

| Session | Target Research Question / Paper Table | Ablation / Model | Scope & Case Count | Est. Runtime | Output Artifact |
| --- | --- | --- | --- | ---: | --- |
| **Session 1** | **Main System Evaluation (`RQ1`–`RQ3`, `RQ5`)** — Full VaultSOC across all 6 domains incl. Agentic/ARTEX (`SC05`) | **`B3`** (Full Playbooks + PBAC + Step-5 Calibration + Memory `M2`) · `qwen2.5:3b` | `SC01`–`SC06` (`6 × 24 = 144` cases) | `~2h 35m` (+30m pre/post = **`3h 05m`**) | `ALL_SCENARIOS_B3_<ts>/` |
| **Session 2** | **Memory & Calibration Ablation (`RQ2`–`RQ3`)** — Playbooks + PBAC without Memory/Calibration (`B2`) | **`B2`** · `qwen2.5:3b` | `SC01`–`SC06` (`144` cases) | `~2h 35m` (**`3h 05m`**) | `ALL_SCENARIOS_B2_<ts>/` |
| **Session 3** | **Playbook-Only Ablation (`RQ1`)** — Playbooks without Trust-Gated Calibration (`B1`) | **`B1`** · `qwen2.5:3b` | `SC01`–`SC06` (`144` cases) | `~2h 35m` (**`3h 05m`**) | `ALL_SCENARIOS_B1_<ts>/` |
| **Session 4** | **Raw LLM Baseline (`RQ1`–`RQ4`)** — No Playbooks, No Tool Vault Enrichment (`B0`) | **`B0`** · `qwen2.5:3b` | `SC01`–`SC06` (`144` cases) | `~2h 10m` *(shorter prompts)* (**`2h 40m`**) | `ALL_SCENARIOS_B0_<ts>/` |
| **Session 5** *(Optional / Fast)* | **Cross-Model & Replication Study (`RQ4`)** — Small Local SLM (`qwen2.5:1.5b`) + Frontier Cloud LLM comparison + Repeatability (`SC01` & `SC05` ×2) | **`B3`** · `qwen2.5:1.5b` + Cloud API | `144` (`1.5b`, `~1h 30m`) + `144` (Cloud API, `~5m`) + `48` repeats (`~50m`) | `~2h 25m` (**`2h 55m`**) | `ALL_SCENARIOS_B3_*` |

### Core-Hour Budget Check (4-Core × 2 Codespaces)
- **Per 3.5-hour session:** `2 Codespaces × 4 cores × 3.5 hrs = 28 core-hours`.
- **Core 4-session ablation matrix (`B3`–`B0`, `576` balanced cases across all 6 domains):** **`~112 core-hours`** (fits inside GitHub Free `120 core-hours/month` or Pro `180 core-hours/month`!).

---

## 4. Exact Pre-Flight & Execution Commands

### Step A — On Codespace B (`expert-waddle`)
```bash
# 1. Check disk (>= 8 GB free) & clear old Ollama log
df -h / && : > /tmp/ollama.log

# 2. Start Ollama + Langfuse v2 + Netdata
~/llm-host.sh start

# 3. Verify locally before opening Ports tab
curl -s http://127.0.0.1:11434/v1/models
curl -s http://127.0.0.1:3000/api/public/health
```
*(In VS Code / GitHub Codespaces **Ports** tab on `expert-waddle`, confirm **`11434`** and **`3000`** are **Public**.)*

### Step B — On Codespace A (`SOC-BootCamp`)
```bash
# 1. Verify local stack + remote Ollama & Langfuse reachability
curl -s http://127.0.0.1:8089/health | head -c 160; echo
curl -s http://127.0.0.1:8020/health | head -c 160; echo
curl -s http://127.0.0.1:8000/health | head -c 160; echo
curl -s https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1/models
curl -s https://expert-waddle-9649x5w47wgwf9w4-3000.app.github.dev/api/public/health

# 2. Start detached tmux session (replace B3 with B2 / B1 / B0 for Sessions 2-4)
tmux new -s session1-b3
python3 /workspaces/SOC-BootCamp/triage-agent-workflow/research/experiments/run_isolated_scenario.py \
  --scenario ALL --ablation B3 --model qwen2.5:3b \
  2>&1 | tee /workspaces/SOC-BootCamp/triage-agent-workflow/research/results/session1_B3.log
```
- Detach safely anytime: **`Ctrl+b` then `d`** · Reattach: **`tmux attach -t session1-b3`**.

### Step C — End-of-Session Safe Teardown (Both Codespaces)
```bash
# On Codespace A (VaultSOC): reset SIEM rules & commit results
curl -s -X POST http://127.0.0.1:8089/api/scenarios/reset-all
cd /workspaces/SOC-BootCamp && git status -s triage-agent-workflow/research/results/
```
Then stop both Codespaces cleanly from the GitHub Codespaces menu so no background idle timeout interrupts an open write and zero core-hours are wasted.
