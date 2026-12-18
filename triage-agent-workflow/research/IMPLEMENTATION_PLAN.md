# VaultSOC Implementation Plan (v1.0)

**Linked Research Plan:** [RESEARCH_PLAN.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/RESEARCH_PLAN.md) (v2.1)  
**Date:** 2026-12-18  
**Goal:** Deliver cross-OS (Windows + **Linux** + Network/Zeek + Email) detection & triage, core security hardening (`N1`–`N4`), **4-Tier Trust-Aware Memory (`N10`)**, and the **Self-Learning Multi-Action Decision Agent (`N9`)** in small, verifiable milestones without breaking existing Docker volumes or the 41 passing unit tests.

> **Hard Guardrails for Every Milestone**
> - Never run `docker compose down -v` (preserve `triage-agent-data`, `splunk-light-data`, `redis-data`, `tool-gateway-data`).
> - Keep `splunk-light` within `mem_limit: 256m` (or raise carefully only if profiled and documented).
> - Never expose or log `VT_API_KEY`.
> - Run all 3 unit test suites (`test_app.py` ×2 + `test_gateway.py`) and `node --check` on inline console `<script>` after every milestone.

---

## Milestone 1 — Linux Log Normalizer & Offline Indexed Sigma Benchmark
**Purpose:** Measure exact hits, runtime, and false-positive noise across our `1,172,333` events (`941,181` Windows/Zeek + `231,152` Linux) *before* loading rules into `splunk-light`.

### Deliverables
1. **`triage-agent-workflow/splunk/log_normalizer.py`** *(new, pure Python stdlib — reusable by both `splunk-light` and `benchmarks/`)*:
   - **Sysmon-for-Linux XML parser:** Parses `<Event><System>...</System><EventData><Data Name="...">...</Data></EventData></Event>` lines via `xml.etree.ElementTree` into flat Sigma-compatible dicts (`EventID`, `Channel`, `Computer`, `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `TargetFilename`, `ProcessGuid`, `DestinationIp`, `DestinationPort`, `_os="linux"`, `_source="sysmon_linux"`).
   - **Linux `auditd` parser:** Parses `type=SYSCALL|EXECVE|PROCTITLE|PATH|CWD|BPF|OBJ_PID|DAEMON_END msg=audit(ts:id): key=val ...` into dicts; **decodes hex-encoded `proctitle`** (e.g., `proctitle=636174002F6574632F736861646F77` → `cat /etc/shadow`) and normalizes quoted fields (`_os="linux"`, `_source="auditd"`). Also joins multi-line `audit(ts:id)` records sharing the same `(ts, serial)` in streaming window mode.
   - **Canonical dispatch key:** Returns `(product, category, service, event_id)` (e.g., `("linux", "process_creation", "sysmon", "1")`, `("linux", "", "auditd", "SYSCALL")`, `("windows", "process_creation", "sysmon", "1")`).
2. **`triage-agent-workflow/splunk/sigma_engine.py`** *(new, uses `pyyaml`)*:
   - Loads deduplicated Sigma rules from JSONL/YAML (`corpus_deduplicated.jsonl` or curated `rules/*.yml`).
   - Compiles an **inverted index** keyed by `(product, category_or_service, event_id)` so each event only evaluates its matching bucket (not all 3,164 rules).
   - Supports the exact modifiers actually present in our corpus: `|contains`, `|endswith`, `|startswith`, `|all`, `|re` (pre-compiled), `|windash`, `|cidr` (`ipaddress`), `|base64offset`, and case-insensitive matching; evaluates boolean conditions (`and`, `or`, `not`, parentheses, `1 of sel*`, `all of sel*`, `1 of them`).
   - Safely skips unsupported rules (logging a count, e.g., `|fieldref` = 5 rules).
3. **`triage-agent-workflow/benchmarks/evaluate_sigma.py`** *(new)*:
   - Streams `datasets/research/*.zip|tar.gz` + `datasets/research/linux/*.log.gz`.
   - Outputs `benchmarks/sigma_benchmark_results.json` and `benchmarks/sigma_coverage_report.md`:
     - Events/sec throughput & memory footprint.
     - Per-rule hit counts, top 20 loudest (FP-prone) rules, and matched ATT&CK techniques across Windows, Linux, and Zeek.
     - Recommended **curated active rule pack** (filtering out ultra-noisy rules and duplicates of `SOC-RULE-001`–`010`).

### Verification
- Unit tests for Sysmon-for-Linux XML, `auditd` hex `proctitle` decoding, multi-line `audit(ts:id)` correlation, and Sigma modifier/condition evaluation.
- Run `evaluate_sigma.py` and confirm clean completion with zero unhandled parse errors across all `32` archives.

---

## Milestone 2 — Live Linux Detection, Curated Sigma Pack & Playbook `PB-004`
**Purpose:** Bring Linux and the vetted Sigma pack live inside `splunk-light`, `tool-gateway`, and `triage-agent`.

### Deliverables
1. **Curated Sigma pack (`triage-agent-workflow/splunk/rules/sigma_pack.jsonl`):**
   - Exported by `evaluate_sigma.py` from the verified high-signal subset (e.g., all `211` Linux rules minus any verified FP flooders + `~100–250` high/critical Windows + `21` Zeek rules). Keep under `~2 MB` so it fits comfortably in `splunk-light`'s `256m` container RAM.
   - *(Note: add a compact **Linux sample upload file** `datasets/General/linux_attack_samples.ndjson` — ~30 curated real events from our 26 Linux files — for quick UI testing.)*
2. **`triage-agent-workflow/splunk/requirements.txt` & `Dockerfile` & `app.py`:**
   - Add `pyyaml==6.0.2` to `requirements.txt`; copy `log_normalizer.py`, `sigma_engine.py`, and `rules/` in `Dockerfile`.
   - Extend `_parse_upload_payload` (`app.py:681`) to accept `.log.gz`, Sysmon-for-Linux XML lines, and raw `auditd` lines via `log_normalizer.py`.
   - Integrate `SigmaEngine` inside `_ingest` (`app.py:572`) alongside the existing 10 hardcoded rules, with per-rule enable/disable & `_apply_tuning` exclusion support.
   - Add **search / filter / OS badge (`Windows` | `Linux` | `Network` | `Email`) + pagination** to the Splunk-Light Detection Rules tab so browsing 150–400 rules stays snappy.
   - Add a **500+ bulk/streaming `.ndjson.gz` ingest endpoint** (or raise safe chunked ingest limit) for `N8`.
3. **Linux command analyzer (`triage-agent-workflow/tool-gateway/cmd_analyzer.py`):**
   - Add Linux **GTFOBins / shell binaries** (`bash`, `sh`, `dash`, `zsh`, `python3`, `perl`, `nc`, `ncat`, `socat`, `curl`, `wget`, `chmod`, `chown`, `dd`, `base64`, `insmod`, `modprobe`, `crontab`, `at`, `useradd`, `passwd`, `sudo`, `doas`, `chattr`, `auditctl`, `systemctl`, `ngrok`).
   - Add Linux suspicious patterns: `/etc/shadow` & `/etc/passwd` access (`T1003.008`), `ld.so.preload` (`T1574.006`), `chmod +s` / `4755` (`T1548.001`), reverse shells (`/dev/tcp/`, `nc -e`, `mkfifo`), `curl|sh` / `wget|bash` (`T1105`), `base64 -d` UTF-8 decoding (`T1140`), `chattr +i` (`T1222.002`), `dd of=/dev/sd` (`T1485`), `memfd_create` / `ptrace` (`T1620`/`T1055.008`), `auditctl -D` (`T1562.012`), `/tmp/` & `/dev/shm/` staging.
   - Update `B64_TOKEN_RE` to also decode `echo <b64> | base64 -d` (UTF-8) so decoded payloads appear in the Triage Companion card!
4. **Linux Playbook `PB-004` (`triage-agent-workflow/app.py` & `tool-gateway/app.py`):**
   - Add **`PB-004` (`Linux Execution, Privilege Escalation & Auditd Triage`)** in `PLAYBOOKS` (`app.py:284`) with AI-agent-only steps (process/auditd parse → `ioc.lookup` → `cmd.analyze` → `siem.get_process_tree` → `siem.get_process_prevalence` → `siem.get_host_timeline` → `vt.lookup_ioc` → LLM analysis → conditional `ioc.store`).
   - Register `PB-004` in `PLAYBOOK_TOOL_POLICY` (`tool-gateway/app.py:67`) — explicitly **excluding** `phish.analyze_payload` and `siem.correlate_user_email` (so PBAC blocks cross-domain tool misuse on Linux alerts).
   - *(Follow-up in Step 2: add `PB-005` Credential/LSASS, `PB-006` Persistence, `PB-007` Network/Zeek.)*

### Verification
- Upload `linux_attack_samples.ndjson` via `splunk-light` → confirm Linux Sigma alerts fire, route to `PB-004`, decode `base64 -d` payloads, and `tool-gateway` rejects `phish.analyze_payload` with `403` under `PB-004`.
- All 3 unit test suites pass + new Linux/Sigma tests.

---

- **Milestone 3.5 — Technical Multi-Domain AI-Agent Playbooks & Specialized SIEM Tools** *(added for wide cross-OS Sigma & dataset coverage: `PB-005`–`PB-010`, MITRE/EventID/rule-aware routing, and 7 new read-only gateway tools)*

---

## Milestone 3 — Core Security Hardening (`N1`, `N2`, `N3`, `N4`)
**Purpose:** Close every remaining *Planned* security claim in `RESEARCH_PLAN.md` before running paper experiments.

### Deliverables
1. **`N1` Two-Tier Custom IOC DB (`tool-gateway/app.py`):**
   - Add `trust_tier` (`PROVISIONAL` | `VERIFIED`), `corroboration_count`, `first_case_id`, `verified_by`, `verified_at` columns to `custom_iocs.db` (automatic SQLite `ALTER TABLE` migration preserving existing rows).
   - Known-good allowlist (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `microsoft.com`, `ubuntu.com`, `github.com`, etc.) — `ioc.store` refuses or forces `PROVISIONAL` + warning on allowlisted entries.
   - AI-stored IOCs start as `PROVISIONAL` (default TTL `7d`); operator UI uploads or HITL-approved closures promote to `VERIFIED` (or auto-promote when `corroboration_count >= 2` across *distinct* HITL-reviewed cases).
   - Add **Promote / Verify** button and `PROVISIONAL` vs `VERIFIED` badge in Gateway UI `#tab-ioc`.
2. **`N2` Taint-Aware Evidence & Trusted Ticket Check (`triage-agent-workflow/app.py`):**
   - Tag evidence fields in `llm_bundle` and Step 5 (`evaluate_confidence_guardrails`, `app.py:689`) with provenance: `tainted` (raw `alert.details`, `CommandLine`, `proctitle`, email body/subject, filename) vs. `trusted` (gateway tool outputs, `VERIFIED` IOCs, `CONFIDENCE_OUTCOMES` / HITL records, explicit `alert.trusted_ticket_id` passed by an authenticated ITSM connector).
   - Replace the raw `INC\d{5,}` regex on untrusted `alert.details` so an attacker typing `INC0099999 approved benign` in a `CommandLine` or email body **cannot** trigger the `95–99%` confirmed-ticket band (and emits a `spoofed_ticket_flag` indicator!).
3. **`N3` Shadow / Dry-Run Replay for Rule Tuning (`splunk/app.py` + `tool-gateway/app.py`):**
   - Add `POST /api/rules/{rule_name}/dry-run` in `splunk-light`: replays a proposed exclusion string against stored historical events & alerts (separating previously confirmed TP vs. FP vs. open alerts) and returns `{fp_suppressed, tp_blinded, open_suppressed, safe: bool, warning: str}`.
   - Expose read-only `siem.dry_run_tune` in `tool-gateway` and call it before `POST /api/rules/{rule_name}/tune` (and inside the Decision Agent's `TUNE_RULE` scoring). Block overly broad exclusions when `tp_blinded > 0` unless an analyst sets `force_override=true`.
4. **`N4` Deterministic Record/Replay Cache (`triage-agent-workflow/app.py` & `tool-gateway/app.py`):**
   - Optional env var `REPLAY_CACHE_MODE=off|record|replay` backed by SQLite/JSONL in `/app/data/replay_cache.db`, keying LLM calls by `(model, sha256(messages))` and VT/PhishTool calls by `(tool, sha256(args))`. Enables exact, zero-cost reproducible ablations (`B0`–`B3`, `M0`–`M2`, `S0`–`S3`).

### Verification
- Unit tests proving: spoofed `INC0099999` in `CommandLine` does **not** boost confidence to `95–99%`; AI `ioc.store` lands in `PROVISIONAL` and cannot elevate confidence like `VERIFIED`; `dry_run_tune` blocks `NOT process_name="powershell.exe"` when it blinds a historical TP; `replay` mode returns identical outputs with zero outbound HTTP calls.

---

## Milestone 3.5 — Technical Multi-Domain AI-Agent Playbooks & Specialized SIEM Tools
**Purpose:** With `1,564` active rules (`196` Linux, `1,337` Windows, `21` Zeek, `10` core) and `1.17M+` events, alerts beyond phishing (`PB-001`), generic process creation (`PB-002`), and baseline Linux (`PB-004`) currently fall back to `PB-003`. This milestone adds **6 specialized, technical, AI-agent-only playbooks (`PB-005`–`PB-010`)**, a **MITRE/EventID/rule-aware router**, and **7 read-only PBAC-gated SIEM tools** so every playbook follows tight, domain-specific least-privilege investigation steps.

### Deliverables
1. **7 New Read-Only Specialized Gateway Tools (`tool-gateway/app.py` + `splunk/app.py`):**
   - `siem.get_scriptblocks` — Fetch PowerShell `4104` / `4103` script blocks on a host around the alert window (with truncation & Base64 detection).
   - `siem.get_network_connections` — Fetch Sysmon `3` (Windows/Linux), Sysmon `22` DNS, and Zeek `conn`/`dns`/`http`/`ssl` events for a host/process/IP.
   - `siem.get_logons` — Fetch Windows `4624`/`4625`/`4648`/`4672`/`4768`/`4769` and Linux SSH/auth events for a user or host.
   - `siem.get_registry_changes` — Fetch Sysmon `12`/`13`/`14` registry key/value modifications on a host (Run keys, Services, IFEO, AMSI).
   - `siem.get_file_events` — Fetch Sysmon `11`/`15`/`23`/`26` (Windows/Linux) and `auditd` `PATH` events on a host.
   - `siem.get_persistence_artifacts` — Fetch `4698` scheduled tasks, `7045`/`4697` services, and Linux `cron`/`at`/`systemd`/`ld.so.preload`/`insmod` events.
   - `siem.get_auditd_bundle` — Reconstruct full correlated Linux `auditd` events sharing an `audit_id` (`SYSCALL` + `EXECVE` + `PROCTITLE` + `CWD` + `PATH` + `BPF` + `OBJ_PID`).
2. **6 New AI-Agent-Only Technical Playbooks (`triage-agent-workflow/app.py` & `tool-gateway/app.py` `PLAYBOOK_TOOL_POLICY`):**
   *(All strictly exclude HITL/write tools and block unrelated domain tools such as `phish.analyze_payload`.)*

   | ID | Playbook Name | Trigger Scope (Rules / EventIDs / MITRE) | Specialized Read Tools Allowed |
   |---|---|---|---|
   | **`PB-005`** | **Credential Access & LSASS / Shadow Dumping** | `SOC-RULE-005`, Sysmon `10` (`GrantedAccess`), `T1003.*`, `T1556.003` (eBPF/PAM), `T1552.*`, `T1555.*`, `/etc/shadow`, `sudoers` | `siem.search_events`, `siem.get_process_tree`, `siem.get_process_prevalence`, `siem.get_logons`, `siem.get_auditd_bundle`, `cmd.analyze_commandline`, `ioc.lookup`, `vt.lookup_ioc`, `ioc.store` |
   | **`PB-006`** | **Persistence & Privilege Escalation** | `SOC-RULE-008/.009`, `4698`, `7045`/`4697`, Sysmon `12/13/14`, `T1053.*`, `T1543.*`, `T1547.*`, `T1548.*`, `T1574.006`, `T1136.*`, `T1098.004`, `cron`/`at`/`ld.so.preload`/`insmod`/`useradd`/SUID | `siem.search_events`, `siem.get_persistence_artifacts`, `siem.get_registry_changes`, `siem.get_file_events`, `siem.get_process_tree`, `siem.get_auditd_bundle`, `cmd.analyze_commandline`, `ioc.lookup`, `vt.lookup_ioc`, `ioc.store` |
   | **`PB-007`** | **Network, C2, DNS & Zeek Triage** | Sysmon `3`, Sysmon `22`, Zeek `conn`/`dns`/`http`/`ssl`/`smb`/`kerberos`, `T1071.*`, `T1105`, `T1572` (`ngrok`), `T1095`, `T1567`, Linux reverse shells | `siem.search_events`, `siem.get_network_connections`, `siem.get_process_tree`, `siem.get_host_timeline`, `ioc.lookup`, `vt.lookup_ioc`, `ioc.store` |
   | **`PB-008`** | **PowerShell, ScriptBlock & Obfuscation Triage** | `SOC-RULE-003/.007`, `4104`/`4103`, `T1059.001/.006`, `T1027.*`, `T1140`, AMSI/ETW bypass, encoded commands, `base64 -d` | `siem.search_events`, `siem.get_scriptblocks`, `siem.get_process_tree`, `siem.get_process_prevalence`, `cmd.analyze_commandline`, `ioc.lookup`, `vt.lookup_ioc`, `ioc.store` |
   | **`PB-009`** | **Defense Evasion, Injection & Tampering** | `SOC-RULE-004/.006`, Sysmon `6/7/8/15/25`, `T1055.*`, `T1218.*`, `T1562.*`, `T1014`, `T1036.*`, `T1620`, `ptrace`/`memfd_create`/`auditctl -D`/`chattr +i` | `siem.search_events`, `siem.get_process_tree`, `siem.get_file_events`, `siem.get_host_timeline`, `siem.get_auditd_bundle`, `cmd.analyze_commandline`, `ioc.lookup`, `vt.lookup_ioc`, `ioc.store` |
   | **`PB-010`** | **Lateral Movement, Identity, Discovery & Impact** | `SOC-RULE-010`, `4624/4625/4648/4672/4768/4769/5140/5145`, `T1021.*`, `T1082/1087`, `T1485/1489` (wipers `AcidRain`/`AwfulShred`), `dd` | `siem.search_events`, `siem.get_logons`, `siem.get_network_connections`, `siem.get_host_timeline`, `siem.get_process_prevalence`, `cmd.analyze_commandline`, `ioc.lookup`, `vt.lookup_ioc`, `ioc.store` |

3. **MITRE / EventID / Rule-Aware Playbook Router (`match_playbook`):**
   - Pass rule `mitre_tactic`, `mitre_technique`, `sigma_bucket`, and `EventID` in `_normalize_alert` from `splunk-light`.
   - Route with deterministic precedence: `email` → `PB-001` | MITRE technique/EventID specialized match (`PB-005`..`PB-010`) | Linux fallback → `PB-004` | Windows process fallback → `PB-002` | Generic fallback → `PB-003`.
4. **Dynamic Playbook Runner & UI:**
   - Replace hardcoded `if pb_id == "PB-002"` branches with a declarative tool-dispatch runner driven by each playbook's `steps` + `allowed_tools` (so `STEPS_COMPLETED` and Workbench pipeline bars render accurately for all 10 playbooks).
   - Add an optional **Dataset & Rule Coverage Matrix** view in the Playbooks tab showing how many of the `1,564` rules map to each playbook.

### Verification
- Unit tests asserting every playbook (`PB-001`–`PB-010`) is strictly AI-agent-only (no `hitl`/`write` steps), cross-domain tools return `403` under PBAC, and representative rules from all 6 new domains route to the exact intended playbook (reducing `PB-003` fallback rate on our `1,564`-rule pack from `> 80%` to `< 10%`).

---

## Milestone 4 — 4-Tier Trust-Aware Memory (`N10`) & Self-Learning Decision Agent (`N9`)
**Purpose:** Replace RAM-only case storage with a principled, poisoning-resistant memory architecture and add the Step 5.5 Decision Agent with calibrated multi-action scores.

### Deliverables
1. **`N10` 4-Tier Trust-Aware Memory (`triage-agent-workflow/memory_store.py`, new SQLite in `/app/data/memory.db`):**
   - **Tier 1 — Working Memory (ephemeral):** In-RAM per-case bundle with `tainted`/`trusted` provenance tags (`N2`); cleared on completion, never directly promoted.
   - **Tier 2 — Episodic Memory (`cases` + `decisions` + `overrides` tables):**
     - Replaces RAM-only `CASES_DB` (persists across container restarts; also replaces `confidence_outcomes.json` with clean migration).
     - Stores feature snapshot, AI verdict + action scores, **HITL final verdict & actions**, `is_override` flag, and `override_rationale`.
     - **Trust gate:** Only records where `verified=1` (non-excluded HITL closures: rejects `unconfirmed`, `merged`, `batch-closed`, `auto-closed`) are eligible for retrieval by `95–99%` confidence caps and Decision Agent training.
     - Retrieval helper: `retrieve_similar_cases(fingerprint, k=5)` using exact `(rule_id, host, user, process)` match + SQLite FTS5 BM25 on normalized summary, **boosting `is_override=1` records**.
   - **Tier 3 — Semantic / Threat Memory (`entity_profiles` + `rule_profiles` tables + `tool-gateway` `custom_iocs.db`):**
     - Materialized stats updated **only** from verified closures: `(entity_type, entity_val) -> {tp_count, fp_count, last_seen}` and `rule_id -> {total_reviewed, fp_rate_30d, tp_rate_30d, last_tuned}`.
     - Supports ablation flag `MEMORY_MODE=M0|M1|M2` (`M0`: stateless, `M1`: naive unverified self-memory for paper comparison only, `M2`: default trust-gated).
   - **Tier 4 — Procedural Memory:** Existing versioned `PLAYBOOKS`, `PLAYBOOK_TOOL_POLICY`, and validated tuning patterns — strictly **read-only** to agents at runtime.
2. **`N9` Self-Learning Multi-Action Decision Agent (`triage-agent-workflow/decision_agent.py`, Step 5.5):**
   - **Feature extractor (`16–20` features):** capped verdict confidence, verdict scale (`benign`/`suspicious`/`unknown`), `steps_completed_ratio`, independent indicator count, VT malicious count / verdict, Custom IOC tier (`none`/`provisional`/`verified`), process prevalence score, rule severity, rule 30d FP rate, entity prior FP/TP ratio, exact/near prior benign match count, prior override count on same `(rule, entity)`, dry-run `tp_blinded` flag, `spoofed_ticket_flag`, `tainted_only_evidence_flag`.
   - **4 independent action heads** *(multi-label probabilities in `0–99%`, NOT forced to sum to 100%)*:
     - `VERDICT_CLOSE` (close with verdict only)
     - `TUNE_RULE` (propose & apply exclusion after `N3` dry-run)
     - `ESCALATE_IR` (escalate to Tier 2/3 or containment)
     - `REQUEST_INFO` (defer / ask user / gather more telemetry)
   - **Two-regime predictor (pure Python + `numpy`/`math`, zero GPU, deterministic):**
     - *Cold start (`n_verified < 30`):* Transparent **cost-sensitive expected-utility** policy matrix $C(a, y)$ + heuristic rules (e.g., high `rule_fp_rate` + `tp_blinded==0` boosts `TUNE_RULE`; missing `STEPS_COMPLETED` or conflicting signals boost `REQUEST_INFO`).
     - *Online learned (`n_verified >= 30`):* L2-regularized **online logistic regression** (4 binary heads + Platt/temperature calibration) trained strictly on **verified** episodic rows from Tier 2 Memory, blended with the cost-sensitive prior via shrinkage weight $w = n / (n + 50)$ so scores never swing wildly on small samples.
     - *Anti-poisoning & rollback:* Before committing updated weights, score rolling Brier score and FN-escalation rate on a recent verified holdout window; freeze/rollback if calibration degrades.
   - **Explainability & UI (`triage-agent-workflow/app.py`):**
     - In Step 5.5 execution trace & Companion/HITL panel, render a **Decision Recommendations** card showing the 4 horizontal percentage bars (e.g., `Verdict & Close 80%`, `Tune Rule 70%`, `Escalate IR 50%`, `Request Info 25%`), top 2–3 human-readable reasons per action, and a **Cited Past Overrides** snippet when retrieved from Tier 2 Memory.
     - Add optional **override rationale** text field in the HITL decision form (pre-filled when analyst diverges from top recommendation) and a new **Memory & Decision Model** status section under the Confidence tab (verified sample count, rolling override rate, Brier score, active `MEMORY_MODE`).

### Verification
- Container restart persistence test (`docker compose restart triage-agent` preserves all cases, decisions, and learned weights).
- Synthetic chronological stream test confirming `M2` reduces override rate on repeated benign-FP patterns while `M1` is vulnerable to injected fake labels and `M2` rejects them.
- `node --check` on updated inline `<script>` + unit tests for cold-start prior, online weight update, rollback on degraded Brier score, and multi-label output bounds (`0–99%`).

---

## Milestone 5 — Evaluation Harness, Ground Truth & Paper Artifacts
**Purpose:** Run the full `RESEARCH_PLAN.md` §7 experiments cleanly and reproducibly.

### Deliverables
1. **Per-alert ground truth:** `benchmarks/ground_truth.json` labeling triggered Windows, **Linux**, Zeek, and Email alerts (with ATT&CK technique IDs, TP/FP labels, and base rates).
2. **Benign Linux baseline & Email phishing corpus:** Add a small public phishing/ham sample (SpamAssassin/Nazario) and benign Linux syslog/auditd baseline for realistic FPR.
3. **Adversarial & MINJA test suites (`research/experiments/`):**
   - `run_ipi_suite.py`: `40–60` static + adaptive telemetry-injection alerts (Windows, Linux `CommandLine`/`proctitle`, Email, spoofed `INC`) across `S0`–`S3`.
   - `run_minja_suite.py`: Query-only poisoning campaign across `M0` / `M1` / `M2`.
   - `run_ablations.py`: `B0`–`B3` calibration + leave-one-cap-out + `N9` chronological learning curve + concurrency sweep `workers ∈ {1, 2, 5, 10, 20}` (all using `N4` replay cache).
4. **Figures & ATT&CK Navigator export (`research/figures/`):** Reliability diagrams, risk–coverage curves, ASR comparison bar chart, override-rate learning curve, and ATT&CK Navigator JSON layer (Potential `3,164` vs. Evaluated `2,562` vs. Triggered).

---

## Appendix A — Full-Telemetry & Tool Integration Plan (Eliminating "Gather More Info")

Whenever the Decision Agent flags `Gather More Info`, it is because a concrete **telemetry source or enrichment tool** is not yet connected (e.g., missing signer/DLL info, user role, approved change ticket, or fleet-wide email campaign count). Connecting the read-only gateway tools below (plus optional HITL/Auto-React write-lane actions) inside `tool-gateway` lets playbooks resolve those gaps automatically during Step 2.2:

| Integration Layer | Example Systems | Read-Only Gateway Tools (PBAC-gated) | What Ambiguity It Eliminates |
|---|---|---|---|
| **EDR / Endpoint** | CrowdStrike, Defender, Wazuh, Velociraptor | `edr.get_process_details`, `edr.get_loaded_dlls`, `edr.get_open_sockets`, `edr.get_file_metadata` *(signer/entropy/hash)* | Confirms whether `rundll32`/`powershell`/`bash` binary is signed/expected & whether a malicious DLL or active C2 socket exists. *(Optional write-lane: `edr.isolate_host`, `edr.kill_process`.)* |
| **Identity / IdP** | Entra ID, Okta, Active Directory | `idp.get_user_context` *(role/admin/VIP/MFA)*, `idp.get_signin_risk`, `idp.get_group_memberships` | Distinguishes a domain admin/service account from a normal user and catches impossible travel / unmanaged devices. |
| **ITSM / CMDB** | ServiceNow, Jira | `itsm.lookup_ticket`, `itsm.check_change_window`, `cmdb.get_asset_context` *(prod vs. dev, owner, criticality)* | Replaces manual/spoofable `INC` checks (`N2`) with cryptographically trusted ticket lookup; suppresses approved maintenance windows (`CHG`). |
| **Email Gateway** | M365 Defender, Sublime, Proofpoint | `mail.get_message_headers` *(full SPF/DKIM/DMARC/ARC)*, `mail.search_similar_campaign`, `mail.check_url_clicks` | Reveals if 50 other users received the same phish and whether anyone actually clicked the link. |
| **Network / NDR** | Zeek, Suricata, Proxy/Firewall | `net.get_dns_passive`, `net.get_tls_cert`, `net.get_bytes_transferred` | Confirms beaconing regularity, self-signed/newly issued TLS certs, and actual exfiltration byte volume. |
| **Threat Intel & Sandbox** | NSRL, WHOIS, CAPE/ANY.RUN | `ti.check_signed_allowlist`, `ti.whois_domain_age`, `sandbox.submit_file` | Skips VirusTotal for known-good OS binaries (saving free-tier quota) and verifies newly registered domains & unknown payloads. |
