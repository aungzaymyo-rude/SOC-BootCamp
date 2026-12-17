# Research-Grade SOC Evaluation & Gap Analysis Report

- **Date:** 2026-12-17
- **Corpus:** 6 public MITRE ATT&CK / OTRF Security-Datasets archives (**70 MB compressed**, **2.34 GB uncompressed**, **941,181 JSON events**)
- **Harness:** [evaluate_dataset.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/benchmarks/evaluate_dataset.py)
- **Raw Metrics:** [results.json](file:///workspaces/SOC-BootCamp/triage-agent-workflow/benchmarks/results.json)
- **Evaluated Components:** `splunk/app.py` (`_extract_columns`, `_detection_matches`, `_ingest`), `tool-gateway/cmd_analyzer.py` (`analyze_commandline`), and current platform limits (`docker-compose.yml`, `tool-gateway`, `triage-agent`).

---

## 1. Executive Summary

Running our current stack against **941,181 real-world adversarial telemetry events** revealed **zero true-positive recall and a 100% false-positive alert storm**:

| Metric | Observed Value | Takeaway |
|---|---:|---|
| Total JSON events scanned | **941,181** (2,340.1 MB) | 0 JSON parse failures; 0 events > 128 KB |
| Total `SOC-RULE-002` alerts fired | **241,496** | Would overwhelm `triage-agent` immediately |
| False-positive `<empty> -> svchost.exe` noise | **241,496 (100.00%)** | Non-EventID-1 Sysmon rows (12, 13, 7, 11, 3, etc.) |
| True/non-noise alerts fired | **0 (0.00%)** | **0% recall** on APT29, APT3, LSASS, Log4Shell, Zeek |
| Process-creation events (`1` / `4688`) | **2,374** | Excludes 101,904 ECS-formatted APT3 events |
| High-risk commands (`cmd_analyzer >= 60`) missed | **12 / 12 (100%)** | Includes `100/100` encoded PowerShell (`control.exe`, `wmiprvse.exe`) |
| Attack-keyword commands missed | **186** | `lsass`, `comsvcs`, `schtasks`, `whoami`, `nltest`, `iex`, etc. |
| Missed `EventID 10` LSASS `ProcessAccess` | **1,189** | No rule, no playbook |
| Missed `EventID 8` `CreateRemoteThread` | **199** | No rule, no playbook |
| Missed suspicious PowerShell `4104` scripts | **127** (of 1,276) | No rule, no playbook |
| SQLite ingest throughput (2,000-event sample) | **9,858.6 evt/s** | **298.6 MB / 100k events** (~2.8 GB for 941k events) |

---

## 2. Per-Dataset Breakdown

| Dataset | Source | Uncomp. MB | Events | Batches (@500) | Alerts (FP Noise) | Proc Create (`1`/`4688`) | High-Risk CMD Missed | LSASS `10` | PS `4104` Susp. | Net `3` / DNS `22` | Unique SHA-256 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `apt29_evals_day1_manual.zip` | MITRE Eval R2 Day 1 | 367.3 | 196,081 | 393 | 35,222 (35,222) | 910 | 2 | 326 | 10 | 1,230 / 82 | 1,741 |
| `apt29_evals_day2_manual.zip` | MITRE Eval R2 Day 2 | 1,635.0 | 587,286 | 1,175 | 204,791 (204,791) | 1,140 | 10 | 592 | 68 | 2,187 / 146 | 2,568 |
| `apt3_caldera_day1.tar.gz` | MITRE Eval R1 Day 1 (ECS) | 234.9 | 101,904 | 204 | 0 (0) | 0* | 0* | 0* | 0* | 0* / 0* | 0* |
| `lsass_campaign_01_logonpasswords.zip` | OTRF LSASS Campaign 01 | 101.5 | 53,698 | 108 | 1,483 (1,483) | 322 | 0 | 271 | 49 | 140 / 51 | 631 |
| `apt29_day1_zeek_nashua.zip` | APT29 Zeek (10 log types) | 1.0 | 1,725 | 4 | 0 (0) | 0 | 0 | 0 | 0 | — | 0 |
| `log4shell_sysmon_java.zip` | OTRF Log4Shell CVE-2021-44228 | 0.5 | 487 | 1 | 0 (0) | 2 | 0 | 0 | 0 | 5 / 2 | 0 |

*\*`apt3_caldera_day1.tar.gz` uses nested Elastic Common Schema (ECS / Winlogbeat: `event.code`, `winlog.*`, `host.*`), so flat NXLog field lookups returned 0 for every event.*

---

## 3. Sample High-Risk Real Attacks Missed (`cmd_analyzer` ≥ 60)

Our own `cmd_analyzer.py` correctly decoded and scored these APT29 commands as **80–100 / 100**, yet `SOC-RULE-002` never fired because it only checks 9 hardcoded parent-child pairs:

1. **APT29 Day 1** (`EventID 1` & `4688`, score **80**):
   - `powershell.exe -> powershell.exe -nop -w hidden -e aQBmACgAWwBJAG4AdABQAHQAcgBd...`
2. **APT29 Day 2** (`EventID 1` & `4688`, score **100**):
   - `control.exe -> PowerShell.exe -exec bypass -Noninteractive -windowstyle hidden -e WwBTAHkAcwB0AGUAbQ...`
3. **APT29 Day 2** (`EventID 1` & `4688`, score **100**):
   - `wmiprvse.exe -> powershell.exe -enc JAB3AGMAIAA9ACAATgBlAHcALQBPAGIAagBlAGMAdAA...`

---

## 4. Prioritized Gaps & Root Causes

### P0 — Critical (Blocks Any Real-World Evaluation)
1. **100% FP Alert Storm in `SOC-RULE-002` (`splunk/app.py`):**
   - `child == "svchost.exe" and parent != "services.exe"` runs on *all* Sysmon events (`EventID 12`, `13`, `7`, `11`, `3`, `22`, `18`, etc.) that lack `ParentImage`.
   - **Fix:** Restrict `SOC-RULE-002` strictly to `event_code in {"1", "4688"}` (process creation only).
2. **Only 2 Detection Rules (0% Recall on Real APTs):**
   - `SUSPICIOUS_PARENT_CHILD` only lists 9 pairs (`winword/excel/outlook/wscript/cscript -> powershell/cmd`, `powershell -> rundll32`).
   - Misses `control.exe -> powershell.exe`, `wmiprvse.exe -> powershell.exe`, `powershell.exe -> powershell.exe`, `mshta.exe -> powershell.exe`, `cmd.exe -> bitsadmin.exe`, encoded PowerShell flags, LSASS `EventID 10`, `CreateRemoteThread` `EventID 8`, PowerShell `4104` ScriptBlocks, `4698` scheduled tasks, and `7045` service installs.
   - **Fix:** Add a lightweight Sigma-rule evaluator (starting with 10–15 high-signal Sigma rules) or expand rule matchers for encoded PowerShell, LSASS access (`EventID 10` with `GrantedAccess` `0x1010`/`0x1410`/`0x1438`/`0x1fffff`), `EventID 8`, `4104` ScriptBlock, `4698`, `7045`, and `mshta`/`certutil`/`bitsadmin`/`regsvr32`/`wmic`.

### P1 — High (Breaks Triage Accuracy & Multi-Source Support)
3. **Schema Normalization Gap (ECS / Winlogbeat & Zeek):**
   - `101,904` APT3 events (ECS/Winlogbeat) were completely invisible; `1,725` Zeek events had `missing_host = 1,725` and `channel = unknown`.
   - **Fix:** Add an **Ingest Normalization Stage** (mapping NXLog, Winlogbeat/ECS, Sysmon XML/JSON, and Zeek `conn/dns/http/smb/kerberos` into a canonical ECS-like envelope before rule evaluation).
4. **WEC Collector Host Masking (`splunk/app.py`):**
   - `_extract_columns` checks `host` before `Hostname`/`Computer`. In Windows Event Collector (WEC) datasets, `host` is the forwarder (`wec.internal.cloudapp.net`), so **all endpoints collapse into `distinct_hosts = 1`**, breaking `siem.get_process_tree` and `siem.get_process_prevalence`.
   - **Fix:** Prefer `Hostname` / `Computer` / `winlog.computer_name` over `host` when `host` is a collector/forwarder (or store both `endpoint_host` and `collector_host`).
5. **Cross-Source Duplicate Alerts (`EventID 1` vs `4688`):**
   - Every APT29 process fires both Sysmon `1` and Security `4688`.
   - **Fix:** Deduplicate/correlate alerts by `(endpoint_host, process_name, command_line, time_bucket)` before enqueuing into `triage-agent`.

### P2 — Medium (Scale, Persistence & Missing Playbooks)
6. **Upload & Storage Limits:**
   - `MAX_UPLOAD_EVENTS = 500` requires **1,175 uploads** for APT29 Day 2 (587k events). SQLite grows at **~299 MB / 100k events** while `splunk-light` has `mem_limit: 256m`, and `triage-agent` stores `CASES_DB` only in RAM (lost on restart).
   - **Fix:** Add streaming `.ndjson.gz` / `.zip` CLI/API bulk ingest; persist `CASES_DB` to SQLite in `triage-agent-data`; move `splunk-light` or support real Splunk / OpenSearch for >100k events.
7. **VirusTotal Free-Tier Exhaustion (4 req/min, 500/day):**
   - APT29 Day 2 alone has **2,568 unique SHA-256 hashes + 152 public IPs + 54 domains** (> 5 days at 500/day).
   - **Fix:** Persist VT cache in Redis/SQLite (with TTL), add a signed-Microsoft / NSRL hash allowlist to skip OS binaries, and only call VT on alerted cases (not raw telemetry).
8. **Missing Playbooks & Tools:**
   - Currently only `PB-001` (Email), `PB-002` (Process Execution), and `PB-003` (Generic).
   - **Needed playbooks:** `PB-004` Credential Access / LSASS (`EventID 10`, `4104`), `PB-005` Persistence (`4698`, `7045`, `EventID 12/13`), `PB-006` Network / C2 / DNS (Sysmon `3`/`22` + Zeek `conn`/`dns`/`ssl`/`smb`), `PB-007` Identity / Lateral Movement (`4624`/`4625`/`4648`/`4769`/`5140`/`5145`).
9. **Missing Evaluation Modalities:**
   - This benchmark covered endpoint + network. Add large public **email/phishing** (e.g., SpamAssassin / Enron / Phishing Pot) and **cloud/identity** (e.g., Splunk BOTS v3 / Azure AD / CloudTrail) datasets before claiming end-to-end recall.

---

## 5. Recommended Roadmap of Required Stages

| Stage | Goal | Concrete Deliverables |
|---|---|---|
| **Stage 1: Fix P0 Signal-to-Noise** | Eliminate 100% FP storm & catch high-risk APT process/credential events | Guard `SOC-RULE-002` with `event_code in {"1","4688"}`; add rules for encoded PowerShell, LOLBins, LSASS `EventID 10`, `EventID 8`, `4104` ScriptBlock, `4698`, `7045`; fix `Hostname`/`Computer` precedence over WEC `host`. |
| **Stage 2: Normalization & Dedup Layer** | Make ECS/Winlogbeat, NXLog, and Zeek first-class citizens | Canonical ingest normalizer (fixes 101k APT3 events + Zeek host/sourcetype); dedup `EventID 1` + `4688` + alert clustering by `(host, entity, rule, window)`. |
| **Stage 3: Sigma Rule Engine + New Playbooks** | Move from 2 hardcoded rules to research-grade coverage | Import ~15–25 vetted Sigma rules (pySigma or lightweight YAML matcher); add `PB-004` (LSASS/Cred), `PB-005` (Persistence), `PB-006` (Network/Zeek), and new read-only gateway tools (`siem.get_network_connections`, `siem.get_scriptblocks`, `siem.get_logons`). |
| **Stage 4: Scale, Persistence & VT Quota** | Survive 100k–1M event replays & container restarts | Streaming `.ndjson.gz`/`.zip` bulk ingest endpoint; persist `CASES_DB` to SQLite; Redis-backed VT cache + signed-binary allowlist + rate-limit queue; optional real Splunk/OpenSearch backend. |
| **Stage 5: Labeled Ground-Truth Benchmarking** | Measure real Precision / Recall / F1 / ECE across every stage | Add ATT&CK technique labels (from OTRF metadata) + public phishing corpus (SpamAssassin/Enron); compute Precision/Recall/F1, MTTD, MTTR, token cost, and Confidence ECE automatically in `benchmarks/`. |
