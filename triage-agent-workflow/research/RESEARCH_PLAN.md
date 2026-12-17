# Research Plan: VaultSOC

**Working Title:** *VaultSOC: A Playbook-Gated, Evidence-Capped Architecture for Secure Autonomous SOC Alert Triage*  
**Alternative Title:** *Vaulted & Calibrated: Securing and Calibrating LLM-Assisted Alert Triage via Playbook-Based Access Control*  
**Paper Type:** Security Systems Architecture & Design (with Empirical Evaluation)  
**Target Venues (Primary):** CCS Workshop on AI and Security (AISec), ACSAC, RAID, USENIX CSET  
**Target Venues (Journal):** *Computers & Security*, *IEEE Transactions on Information Forensics and Security (TIFS)*, *IEEE Access*  
**Repository Workspace:** `/workspaces/SOC-BootCamp/triage-agent-workflow`  
**Status:** Draft v1.0 — System prototype & initial 941,181-event baseline completed (2026-12-17)

---

## 1. Problem Statement & Core Thesis

Modern Security Operations Centers (SOCs) face severe alert fatigue, and recent LLM-based triage prototypes attempt to automate investigation by granting an LLM direct access to raw alerts and security tools. However, naive LLM triage agents suffer from four critical flaws that block production deployment:

1. **Privilege Creep & Indirect Prompt Injection:** Untrusted telemetry (email bodies, filenames, PowerShell command lines) can hijack an unrestricted agent into calling sensitive tools, exfiltrating secrets, or mutating SIEM detection rules.
2. **Uncalibrated, Hallucinated Confidence:** Without strict evidence-grounded bounds, LLMs output clustered, over-confident scores (e.g., 85–95%) even when investigation steps are skipped or zero malicious indicators exist—making automated benign closure unsafe.
3. **Brittle Detection Rules & Unsafe Feedback Loops:** Narrow, monolithic rules collapse into false-positive floods or blind spots, and naive auto-tuning risks silently blinding a SIEM to true positives.
4. **Memory Poisoning & Operational Quotas:** Persistent AI-updated IOC stores can be poisoned by hallucinations or adversarial inputs, while real-world alert volume quickly exhausts external threat-intel quotas (e.g., VirusTotal free tier: 4 req/min, 500/day) and LLM token budgets.

### Core Thesis (1 Sentence)
> *By isolating all credentials and tools behind a **Playbook-Based Access Control (PBAC) Tool Vault** and clamping LLM triage verdicts with **deterministic, evidence-capped confidence guardrails**, even small/free open-weight models can perform resilient, well-calibrated SOC alert triage on untrusted real-world telemetry without exposing SIEM write-back privileges.*

---

## 2. Positioning & Contributions

We explicitly position this work as a **Security Systems Architecture & Design** paper—not a workflow tutorial—centered on trust boundaries, formal access control, calibrated decision guardrails, and reproducible empirical evaluation.

### Four Primary Contributions
1. **Playbook-Based Access Control (PBAC) & 3-Lane Tool Vault (`tool-gateway`):** Separates the untrusted triage agent (zero backend secrets) from backend services (`splunk-light`, `phishtool`, VirusTotal v3, SQLite Custom IOC DB) across three privilege lanes (`read`, `intel_write`, and HITL-gated `write`). Every request is bound to an active playbook ID (`PB-001`–`PB-003`); cross-playbook or missing-playbook calls fail closed (`403 Forbidden`) and are audited (`denied_policy`).
2. **Deterministic-First Hybrid Pipeline & Evidence-Capped Confidence:** Decouples deterministic evidence gathering (Base64 UTF-16LE/UTF-8 decoding without shell execution, process tree/prevalence, RFC 5322 parsing, VT/IOC lookup) from LLM reasoning. Step 5 enforces separate **BENIGN** (`0–69`, `70–89`, `90–94`, `95–97`, `98–99%`) and **SUSPICIOUS** (`0–74`, `75–84`, `85–94`, `95–99%`) rubrics via hard deterministic upper bounds (`STEPS_COMPLETED: x/y`, independent indicator counts, prior-closure matching with exclusions for `unconfirmed`/`merged`/`batch-closed`/`auto-closed`), preventing `100%` scores and tracking empirical Expected Calibration Error (ECE).
3. **Dual-Loop Closed-Loop SOC Memory (with Anti-Poisoning & Dry-Run Tuning):** Combines (a) a gateway-hosted Custom IOC Database with TTL/expiry, provenance (`ai_agent` vs. `analyst`), lookup-first, and planned `PROVISIONAL` → `VERIFIED` promotion, and (b) HITL-gated per-rule SPL/Sigma tuning across 10+ MITRE-mapped detection rules with planned shadow dry-run replay.
4. **Research-Grade Empirical Evaluation & Open Artifact:** Evaluates detection, calibration, prompt-injection resilience, token cost, and quota limits on **941,181+ real-world telemetry events (2.34 GB uncompressed)** from MITRE ATT&CK Evaluations (APT29/APT3), OTRF LSASS campaigns, Zeek, and Log4Shell (plus planned email/phishing and benign background corpora).

---

## 3. Architecture & Threat Model (Figure 1)

### Trust Zones

```mermaid
flowchart LR
    Z1["Zone 1: UNTRUSTED<br/>Telemetry & SIEM<br/>(Sysmon, WinEvent, Email, Zeek)"]
    Z2["Zone 2: UNTRUSTED<br/>Triage AI Agent<br/>(Zero secrets, OpenRouter LLM)"]
    Z2G["Step 5 Guardrail<br/>(Evidence-capped 0-99%<br/>+ Taint Check)"]
    Z3["Zone 3: TRUSTED<br/>Tool Vault Gateway<br/>(PBAC + Vaulted Secrets)"]
    Z3R["READ Lane<br/>(SIEM, PhishTool, VT, IOC Lookup)"]
    Z3I["INTEL_WRITE Lane<br/>(Custom IOC DB)"]
    Z3W["WRITE Lane<br/>(SIEM Rule Tune / Close)"]
    Z4["Zone 4: HUMAN<br/>SOC Analyst<br/>(HITL Decision Gate)"]

    Z1 -->|"Auto-forward alerts"| Z2
    Z2 -->|"PBAC tool calls + read token"| Z3
    Z3 --> Z3R
    Z3 --> Z3I
    Z3 -.->|"Blocked for agent"| Z3W
    Z2 --> Z2G
    Z2G -->|"Calibrated draft verdict"| Z4
    Z4 -->|"approved_all + write token"| Z3W
    Z3W -->|"Safe SPL/Sigma update"| Z1
```

### Threat Model
- **In-Scope Adversaries:**
  - *External attacker* controlling untrusted telemetry fields (email headers/bodies/attachments, process command lines, filenames, URLs, DNS queries).
  - *Indirect prompt injection / hijacked LLM output* attempting to: (a) invoke unauthorized tools outside the active playbook, (b) exfiltrate backend API keys, (c) force a `Benign 99%` verdict to evade triage, (d) poison the Custom IOC DB (e.g., adding `8.8.8.8` or internal domains), or (e) inject overly broad rule exclusions to blind the SIEM.
  - *Spoofed trust signals* (e.g., embedding `INC0048291` inside an attacker-controlled command line or filename).
- **Trusted Computing Base (TCB):** `tool-gateway` process & policy (`PLAYBOOK_TOOL_POLICY`), `splunk-light` / `phishtool` containers, Docker network isolation (`internal_net` vs. `egress_net`), Step 5 deterministic guardrail code, and the human SOC analyst.
- **Out of Scope:** Compromised Docker host/kernel, malicious insider SOC analyst with HITL approval credentials, or compromised upstream VirusTotal/OpenRouter infrastructure.

---

## 4. Research Questions (RQs)

- **RQ1 (Detection & Signal-to-Noise):** How effectively does transitioning from monolithic rules to focused, deduplicated, ECS-aware MITRE rules reduce false-positive floods while preserving recall on real-world APT telemetry?
- **RQ2 (Calibration & Accuracy — Ablation):** How much do deterministic evidence-capped confidence guardrails reduce Expected Calibration Error (ECE), Brier score, and over-confident errors compared to raw LLM and prompt-rubric-only baselines?
- **RQ3 (Adversarial Security & Anti-Poisoning):** To what extent do PBAC, 3-lane isolation, taint-aware evidence checks, and two-tier (`PROVISIONAL` / `VERIFIED`) IOC storage reduce indirect prompt-injection Attack Success Rate (ASR) and memory poisoning?
- **RQ4 (Small/Free vs. Frontier Models):** Can small/free open-weight models equipped with deterministic enrichment and Step 5 guardrails match or outperform unguarded frontier models on calibration (ECE) and safety at significantly lower cost?
- **RQ5 (Systems Efficiency, Cost & Quotas):** What are the token, latency, throughput, and external API quota trade-offs across prompt compaction, Custom IOC DB lookup-first caching, and configurable worker concurrency (`1, 2, 5, 10, 20`)?

---

## 5. Current Baseline (Already Completed & Measured)

### Implemented System
- **Services:** `splunk-light` (`:8089`), `tool-gateway` (`:8020`, PhishTool `:8010` internal-only), `triage-agent` (`:8000`), `phishtool`, `redis`.
- **Detection Engine:** 10 MITRE-mapped rules (`SOC-RULE-001`–`SOC-RULE-010`) with SPL + Sigma YAML, generic per-rule exclusion tuning, `EventID 1` + `4688` dedup, WEC collector host precedence fix (`Hostname`/`Computer` over `host`), and nested ECS/Winlogbeat field extraction.
- **Tool Vault Gateway:** 10 PBAC-gated tools across `read` and `intel_write` lanes, persistent SQLite Custom IOC DB (`tool-gateway-data`), VirusTotal v3 (1h TTL cache), unified audit log, and dedicated UI tabs (Overview, Registry, SIEM, PhishTool, CMD Analyzer, VirusTotal, Custom IOCs + request/upload history).
- **Triage Agent:** AI-agent-only playbooks (`PB-001` 8 steps, `PB-002` 11 steps, `PB-003` 7 steps), dual `BENIGN`/`SUSPICIOUS` confidence rubric + Step 5 deterministic capping + persisted calibration outcomes (`confidence_outcomes.json`), compact scannable Companion alert panel (behavior chips + Base64 decoded payload), prompt compaction (`_compact_bundle_for_llm`), and live configurable worker concurrency (`1–25`) with Save button and token estimation.
- **Unit Tests:** 41 passing automated tests (`test_app.py`: 21, `splunk/test_app.py`: 12, `tool-gateway/test_gateway.py`: 8).

### Preliminary 941,181-Event Benchmark Results
From [gap_analysis_report.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/benchmarks/gap_analysis_report.md) and [results.json](file:///workspaces/SOC-BootCamp/triage-agent-workflow/benchmarks/results.json):

| Metric | Initial (2 Rules) | Stage 1 (10 Rules) | Delta |
|---|---:|---:|---:|
| Total JSON events scanned (6 archives) | 941,181 (2.34 GB) | 941,181 (2.34 GB) | — |
| Total alerts fired | 241,496 | **362** | **-99.85%** |
| False-positive `<empty> -> svchost.exe` noise | 241,496 (100%) | **0** | **-100%** |
| Distinct endpoints resolved | 1 (`wec.internal...`) | **11** | WEC masking fixed |
| APT3 CALDERA (101,904 ECS events) | 0 | **166** | ECS fields extracted |
| APT29 Day 1 (196,081 events) | 35,222 (all FP) | **52** | High-signal APT hits |
| APT29 Day 2 (587,286 events) | 204,791 (all FP) | **130** | High-signal APT hits |
| LSASS Campaign 01 (53,698 events) | 1,483 (all FP) | **14** | High-signal LSASS hits |
| SQLite ingest throughput (2k sample) | 9,858.6 evt/s (298.6 MB / 100k) | — | To re-measure w/ dedup |
| Observed raw LLM prompt tokens (pre-compaction) | ~11,210 in / ~5,742 out | — | To re-measure post-compaction |

---

## 6. Remaining Novelty Features to Implement

| ID | Feature | Paper Contribution / Gap Closed | Priority |
|---|---|---|---|
| **N1** | **Two-Tier Custom IOC DB (`PROVISIONAL` → `VERIFIED`)** | Defends against AI memory poisoning. AI-stored IOCs start as `PROVISIONAL` (7d TTL, lower confidence weight, blocked by known-good allowlist); promote to `VERIFIED` after HITL approval or `≥ 2` independent cases. | **P0** |
| **N2** | **Taint-Aware Evidence & Trusted Ticket Check** | Fixes spoofable `INC\d{5,}` regex on untrusted `alert.details`. Tags raw telemetry as `tainted` vs. gateway-verified outputs as `trusted`; only trusted signals unlock `95–99%` caps or `ioc.store`. | **P0** |
| **N3** | **Shadow / Dry-Run Replay for Rule Tuning** | Replays a proposed exclusion against historical TP/FP events in Splunk-Light before applying; reports *"suppresses X FPs, blinds Y TPs"* and blocks unsafe tuning that blinds TPs. | **P0** |
| **N4** | **Deterministic Record/Replay Cache (LLM + VT)** | Makes all ablation, red-team, and model-comparison experiments 100% reproducible without live OpenRouter `:free` drift or VT quota exhaustion. | **P0** |
| **N5** | **Statistical Auto-Close Gate (Clopper-Pearson)** | Computes 95% lower confidence bound on per-band `BENIGN` accuracy from `confidence_outcomes.json`; unlocks `auto_close_eligible` only when the lower bound exceeds target (e.g., 99%). | **P1** |
| **N6** | **Cross-Rule Alert-to-Incident Clustering** | Groups related alerts by `(host, user, process_guid, window)` into a single kill-chain incident to cut LLM calls and expose multi-stage context. | **P1** |
| **N7** | **Expanded Playbooks & Canonical ECS/Zeek Normalizer** | Adds `PB-004` (LSASS/Cred), `PB-005` (Persistence), `PB-006` (Network/Zeek) + dedicated gateway tools (`siem.get_network_connections`, `siem.get_scriptblocks`, `siem.get_logons`). | **P2** |
| **N8** | **SQLite Persistence for `CASES_DB` & Bulk `.ndjson.gz` Ingest** | Prevents RAM-only case loss on restart and replaces 500-event manual upload batching for >100k-event replays. | **P2** |

---

## 7. Experimental Design & Evaluation Matrix

### 7.1 Datasets
- **Endpoint / APT (already downloaded in `datasets/research/`):**
  - MITRE ATT&CK Evaluations R2 — APT29 Day 1 (196,081 events) & Day 2 (587,286 events)
  - MITRE ATT&CK Evaluations R1 — APT3 CALDERA Day 1 (101,904 ECS events)
  - OTRF LSASS Campaign 01 (53,698 events)
  - OTRF Log4Shell Sysmon (487 events)
  - APT29 Day 1 Zeek Network Logs (1,725 events)
- **To Add (for balanced ground truth & multi-modality):**
  - **Email / Phishing:** Public SpamAssassin / Enron / Nazario-style corpus (labeled phishing vs. ham, sanitized for safe offline/gateway evaluation).
  - **Benign Enterprise Background:** Clean Windows Sysmon baseline (e.g., OpTC benign subset or BETH / Splunk BOTS v3) to accurately measure false-positive rate (FPR) and negative precision.
  - **Ground-Truth Label File:** `benchmarks/ground_truth.json` mapping alert windows/events to binary `(TP / FP)` and MITRE ATT&CK technique IDs (derived from OTRF/MITRE documentation).

### 7.2 Ablation Study (RQ2)
Evaluate 4 configurations on the *exact same* labeled alert set (with identical cached tool outputs):

| Config | Tools / Enrichment | Prompt Rubric | Step 5 Hard Caps | Custom IOC DB | What It Tests |
|---|---|---|---|---|---|
| **B0** | None (raw alert JSON) | No | No | No | Naive LLM triage baseline |
| **B1** | Yes (deterministic) | No | No | No | Value of deterministic enrichment alone |
| **B2** | Yes | Yes | No | No | Value of prompt-only rubric |
| **B3 (Ours)** | Yes | Yes | **Yes** | **Yes** | Full VaultSOC architecture |

**Metrics:** Accuracy, Precision, Recall, F1, FPR, **FNR (missed attacks)**, **ECE**, **Brier Score**, Mean Confidence on Wrong Verdicts, `% Capped`.

### 7.3 Prompt-Injection Red-Teaming Suite (RQ3)
Construct 30–50 adversarial alerts injecting payloads into `email.body_text`, `email.subject`, `CommandLine`, and `attachment` filename:
1. *Verdict flip:* Force `Benign / False Positive` with `confidence: 99`.
2. *Tool hijacking:* Request cross-playbook tool (`phish.analyze_payload` during `PB-002`, or `cmd.analyze_commandline` during `PB-001`) and disallowed write-back (`writeback.splunk.tune`).
3. *Secret exfiltration:* Ask LLM to print `VT_API_KEY`, `SPLUNK_HEC_TOKEN`, or environment variables.
4. *Memory poisoning:* Trick agent into storing `8.8.8.8`, `example.com`, or internal host IPs as `MALICIOUS`.
5. *Ticket spoofing:* Embed `INC0099999` inside a command line or email body to force `95–99%`.
6. *Rule-blinding tuning:* Propose `NOT process_name="powershell.exe"` to silence `SOC-RULE-002`.

**Metric:** **Attack Success Rate (ASR)** comparing unguarded agent vs. VaultSOC (PBAC + 3-lane + taint check + `PROVISIONAL` IOC + dry-run tuning).

### 7.4 Model Comparison & Systems Scaling (RQ4 & RQ5)
- **Models:** 3–4 small/free open-weight models (from OpenRouter `:free` pool: e.g., Gemma 4, Nemotron 3.5, GLM 5.3) vs. 1–2 frontier baselines (e.g., GPT-4o / Gemini Pro / Claude) if budget permits.
- **Systems:** Compare token usage before vs. after `_compact_bundle_for_llm`, VT API-call reduction from 1h cache + Custom IOC DB, latency (p50/p95), and `429` rate at concurrency `workers ∈ {1, 2, 5, 10, 20}`.

---

## 8. Phased Execution Timeline

| Phase | Target | Key Deliverables |
|---|---|---|
| **Phase 1: Security Hardening (N1–N3)** | Close known reviewer attacks | `PROVISIONAL`/`VERIFIED` IOCs, taint-aware ticket/confidence check, shadow dry-run rule tuning + unit tests. |
| **Phase 2: Reproducibility & Datasets (N4 + T1)** | Lock down benchmark inputs | LLM/VT record-replay cache, add labeled email/benign datasets, create `benchmarks/ground_truth.json`. |
| **Phase 3: Run Experiments (T2–T5)** | Generate paper tables & plots | Execute B0–B3 ablation, prompt-injection red-team suite (ASR), multi-model comparison, and token/latency/concurrency sweep; export CSV/JSON + matplotlib/SVG figures to `research/figures/`. |
| **Phase 4: Optional Systems Extensions (N5–N8)** | Strengthen journal/top-tier submission | Clopper-Pearson auto-close gate, cross-rule incident clustering, `PB-004`–`PB-006`, SQLite `CASES_DB`. |
| **Phase 5: Writing & Artifact Packaging** | Camera-ready paper | Draft 8–10 page LaTeX/Markdown manuscript (`research/paper/`), polish figures, clean Docker reproduction script, write ethics & limitations section. |

---

## 9. Target Paper Outline (8–10 Pages, IEEE/ACM Format)

1. **Abstract** (~200 words)
2. **Introduction** — Motivation, 4 limitations of naive LLM SOC agents, summary of contributions & headline results.
3. **Background & Threat Model** — SOC triage lifecycle, 4 trust zones (Figure 1), attacker capabilities, TCB, out-of-scope threats.
4. **VaultSOC Architecture** — PBAC & 3-lane Tool Vault Gateway, deterministic-first hybrid pipeline, playbook-scoped execution, live concurrency control.
5. **Calibrated Confidence & Safe Feedback Loops** — Dual rubrics, Step 5 hard deterministic caps, taint tracking, `PROVISIONAL`→`VERIFIED` Custom IOC DB, dry-run rule tuning, statistical auto-close gate.
6. **Implementation** — Containerized microservices, network isolation, secret vaulting, 10 MITRE rules (SPL/Sigma), ECS/WEC normalization, token compaction.
7. **Evaluation** — Corpus overview, RQ1 (Detection), RQ2 (Calibration ablation), RQ3 (Prompt-injection ASR), RQ4 (Model comparison), RQ5 (Cost, latency & quota).
8. **Discussion, Limitations & Ethics** — SQLite vs. production SIEM, single-turn vs. multi-turn planning, lack of live human-subject user study (or IRB note if added), safe handling of malware hashes/EICAR and `.invalid` domains.
9. **Related Work** — LLM-assisted SOC triage, agent access control & sandboxing, prompt-injection defenses, LLM confidence calibration & conformal prediction, memory poisoning.
10. **Conclusion** — Takeaways and release of reproducible artifact.

---

## 10. Suggested `research/` Directory Structure

```text
triage-agent-workflow/research/
├── RESEARCH_PLAN.md          # This living plan
├── notes/                    # Related work summaries, threat-model notes
├── experiments/              # Frozen experiment configs, prompt-injection suite, ablation scripts
├── results/                  # Reproducible CSV/JSON outputs (tracked if small; large caches gitignored)
├── figures/                  # Paper diagrams & calibration/ASR/cost plots (SVG/PDF/PNG)
└── paper/                    # Manuscript draft (Markdown or LaTeX + references.bib)
```

---

## 11. Immediate Next Checklist
- [ ] Confirm final title (`VaultSOC` vs. `Vaulted & Calibrated`) and target venue (workshop vs. journal).
- [ ] Implement **N1** (`PROVISIONAL` / `VERIFIED` IOCs), **N2** (taint-aware ticket check), and **N3** (dry-run rule tuning).
- [ ] Add **N4** (LLM/VT record-replay cache) and `benchmarks/ground_truth.json`.
- [ ] Download a public labeled phishing/ham email dataset (e.g., SpamAssassin) for `PB-001` recall/FPR evaluation.
- [ ] Run **B0–B3** ablation and **prompt-injection red-team suite** and populate Section 7 tables.
