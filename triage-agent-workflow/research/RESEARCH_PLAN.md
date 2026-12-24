# Research Plan: VaultSOC (v2.1 — Cross-OS, Decision Agent & Trust-Gated Memory)

**Working Title:** *VaultSOC: A Playbook-Gated, Evidence-Capped Architecture for Secure Autonomous SOC Alert Triage*  
**Alternative Title:** *Vaulted & Calibrated: Securing and Calibrating LLM-Assisted Alert Triage via Playbook-Based Access Control*  
**Paper Type:** Security Systems Architecture & Design (with Empirical Evaluation)  
**Primary Area:** *Least-privilege, deterministically-gated LLM agents applied to SOC alert triage*  
**ACM CCS 2012 Concepts:** `Security and privacy → Intrusion/anomaly detection and malware mitigation`; `Security and privacy → Access control`; `Computing methodologies → Natural language processing`  
**Keywords:** *LLM agents, SOC alert triage, least privilege, prompt injection, confidence calibration, human-in-the-loop, memory poisoning*  
**2-Step Target Venues:**
- **Step 1 (Workshop / Short Paper):** **AISec 2027** (ACM CCS workshop, summer 2027) — *alt: ACM DTRAP Field Notes*
- **Step 2 (Full Conference / Journal):** **ACSAC 2027** (systems + artifact badges) or **Computers & Security** (Elsevier) — *USENIX Security / ACM CCS only if adaptive-attack results are strong*

**Companion Files:**
- Literature Review & Gap Report: [LITERATURE_REVIEW_REPORT.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/LITERATURE_REVIEW_REPORT.md) (60 included + 2 provisional papers; 44 Crossref DOIs + 18 arXiv/USENIX/NDSS/NeurIPS)
- Verified Bibliography: [references.bib](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/references.bib) (62 unique entries)
- Search Prompts: [LITERATURE_SEARCH_PROMPTS.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/LITERATURE_SEARCH_PROMPTS.md)
- Implementation Plan: [IMPLEMENTATION_PLAN.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/IMPLEMENTATION_PLAN.md) (file-level engineering roadmap: Linux + Sigma + N1–N3 + N9 + N10)
- Preliminary Benchmark: [gap_analysis_report.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/benchmarks/gap_analysis_report.md)

**Status:** **v2.1 (2026-12-18)** — Promoted **Linux** (Sysmon-for-Linux + `auditd`) to a first-class Step 1 domain (`26` datasets / `231,152` events downloaded); added the **4-tier Sigma rule funnel** (`3,164` unique Sigma rules, `390` ATT&CK techniques/sub-techniques), **N9 Self-Learning Decision Agent**, and **N10 4-Tier Trust-Aware Memory Architecture**.

---

## 1. Problem Statement & Core Thesis

In 2025–2026, LLM-based SOC triage advanced from single-model prompting to tool-using multi-agent investigators with evidence ledgers (e.g., **AIDA** on **ALERT-BENCH**, **CORTEX**, **REFINE**). However, our literature review of 60 papers confirms a sharp split:

1. **SOC-triage agents assume trust:** Recent multi-agent SOC systems optimize accuracy while treating tool access, verbalized confidence, and learned memory/skills as trusted—with **no** prompt-injection evaluation.
2. **Agent-security defenses target office tasks, not SOC telemetry:** Deterministic defenses (**CaMeL**, **Fides**, **Progent**, **IsolateGPT**, **MCP-Secure**) are evaluated almost exclusively on generic productivity/e-banking suites (**AgentDojo**), not on SOC telemetry that is *adversary-authored by construction*.
3. **No calibration against analyst verdicts:** Verbalized LLM confidence is systematically overconfident (**Xiong et al., ICLR 2024**), yet our narrowed Scopus search (`Q4b`, 352 hits) found **zero** papers calibrating LLM triage verdicts against human analyst labels.
4. **Unprotected feedback loops & memory poisoning:** Adaptive triage frameworks like **REFINE** explicitly assume clean dispositions, while **AgentPoison**, **PoisonedRAG**, and **MINJA** prove memory can be poisoned even via ordinary queries. Meanwhile, LLM rule papers (**RulePilot**, **Fairbanks 2025**, **Du 2025**) only *generate* new rules from CTI—**none** tune existing SIEM rules from triage outcomes behind a human gate with replay.

### Core Thesis (1 Sentence)
> *By instantiating the bounded-agent principle for SOC triage—isolating credentials and tools behind an external, analyst-authored **Playbook-Based Access Control (PBAC) Tool Vault**, clamping reported confidence in code via **evidence-capped guardrails**, and **write-gating both feedback loops** (provisional IOC memory and replay-verified rule tuning)—even small/free open-weight models achieve resilient, well-calibrated triage on adversary-authored telemetry.*

### Crucial Positioning Guardrail (Addressing Reviewer #2 Up Front)
- **Do NOT claim PBAC is a brand-new generic access-control primitive.** Reviewers will immediately point to **Progent** (`shi2025progent`), **CaMeL** (`debenedetti2026camel`), **Fides** (`costa2025fides`), and **MCP-Secure** (`singh2026mcpsecure`).
- **Instead, claim:** VaultSOC is a *domain-specific, analyst-authored (non-LLM-generated) instantiation* of the bounded-agent principle (`beurerkellner2025patterns`) that (i) removes the policy generator as an injection target, (ii) enforces zero-credential separation outside the agent process with a HITL-only `write` lane, (iii) couples authorization with code-enforced confidence capping, and (iv) evaluates the complete envelope under **adversary-authored SOC telemetry** (in contrast to `chichurov2026adaptive`, which argues against fixed playbooks).

---

## 2. Verified Literature Gaps & Contributions

None of the 60 included papers combines even **two** of VaultSOC's three pillars in a SOC setting:

| Gap ID | Confirmed Gap in Literature | Closest Prior Art | VaultSOC Contribution | Code Status |
|---|---|---|---|---|
| **G1** | SOC triage agents have unscoped tool access and zero telemetry-injection tests | `tsegai2026aida`, `wei2025cortex`, `chen2026refine` | Zero-credential agent + gateway-enforced PBAC (`read` / `intel_write` / HITL-`write`) | **Live** |
| **G2** | Agent access-control defenses are evaluated on office tasks (AgentDojo), not adversary-authored SOC telemetry | `shi2025progent`, `debenedetti2026camel`, `costa2025fides`, `wu2025isolategpt`, `singh2026mcpsecure` | Domain-specific PBAC evaluated with an AgentDojo-style *injection-in-telemetry* suite (incl. adaptive attacks) | **Planned (Phase 3)** |
| **G3** | Triage feedback loops assume clean labels / clean memory | `chen2026refine`, `dong2025minja`, `chen2024agentpoison`, `zou2025poisonedrag` | **4-Tier Trust-Aware Memory** (Working / Episodic / Semantic / Procedural) + `PROVISIONAL` → `VERIFIED` IOCs + HITL-only episodic promotion | **Live (`N1` + `N10`)** |
| **G4** | No calibration of LLM triage verdicts against analyst ground truth | `xiong2024uncertainty`, `tsegai2026aida`, `yang2024bayesiansoc`, `barbero2022transcend` | Dual `BENIGN`/`SUSPICIOUS` rubrics + hard Step 5 evidence caps + ECE / Brier / risk–coverage vs. HITL verdicts | **Live** (eval planned) |
| **G5** | LLM rule work only *generates* rules from CTI; none tunes existing rules from triage outcomes with replay | `wang2026rulepilot`, `fairbanks2025sigma`, `du2025idsrules` | HITL-gated per-rule SPL/Sigma tuning (`1,564` rules) + shadow dry-run replay against past TP/FP | **Live (`N3`)** |
| **G6** | Taint/IFC not applied to SOC case identifiers (spoofable ticket IDs in logs) | `costa2025fides`, `debenedetti2026camel` | Targeted taint-aware check distinguishing trusted ITSM/gateway fields from untrusted `alert.details` (`INC` IDs) | **Live (`N2`)** |
| **G7** | Triage agents emit only a verdict, not calibrated, self-correcting multi-action recommendations | `tsegai2026aida`, `yang2024bayesiansoc`, `barbero2022transcend` | **Step 5.5 Decision Agent** outputting independent calibrated scores (`VERDICT_CLOSE`, `TUNE_RULE`, `ESCALATE_IR`, `REQUEST_INFO`) learned safely from HITL overrides | **Live (`N9`)** |

---

## 3. Architecture & Threat Model (Figure 1)

### 4 Trust Zones

```mermaid
flowchart LR
    Z1["Zone 1: UNTRUSTED<br/>Telemetry & SIEM<br/>(Windows, Linux Sysmon/auditd,<br/>Email, Zeek)"]
    Z2["Zone 2: UNTRUSTED<br/>Triage AI Agent<br/>(Zero secrets, OpenRouter LLM)"]
    Z2G["Step 5 Guardrail<br/>(Evidence-capped 0-99%<br/>+ Taint Check [N2])"]
    Z2D["Step 5.5 Decision Agent [N9]<br/>(Close / Tune / Escalate /<br/>Request Info + Cost Policy)"]
    MEM["4-Tier Trust-Aware Memory [N10]<br/>(Working | Episodic | Semantic |<br/>Procedural [Read-Only])"]
    Z3["Zone 3: TRUSTED<br/>Tool Vault Gateway<br/>(PBAC + Vaulted Secrets)"]
    Z3R["READ Lane<br/>(SIEM, PhishTool, VT, IOC Lookup)"]
    Z3I["INTEL_WRITE Lane<br/>(Custom IOC DB: PROV→VER [N1])"]
    Z3W["WRITE Lane<br/>(SIEM Rule Tune + Dry-Run [N3])"]
    Z4["Zone 4: HUMAN<br/>SOC Analyst<br/>(HITL Decision Gate)"]

    Z1 -->|"Auto-forward alerts"| Z2
    Z2 -->|"PBAC tool calls + read token"| Z3
    Z3 --> Z3R
    Z3 --> Z3I
    Z3 -.->|"Blocked for agent"| Z3W
    Z2 --> Z2G
    Z2G -->|"Calibrated belief + features"| Z2D
    MEM -->|"Verified prior cases & overrides"| Z2D
    Z2D -->|"Multi-action scores + rationale"| Z4
    Z4 -->|"Verified verdict & overrides"| MEM
    Z4 -->|"approved_all + write token"| Z3W
    Z3W -->|"Replay-checked SPL/Sigma"| Z1
```

### Threat Model
- **In-Scope Adversaries:**
  1. *Untrusted telemetry control:* Attacker influences email headers/bodies/attachments, process command lines, filenames, URLs, and Zeek fields.
  2. *Static & adaptive indirect prompt injection (`zhan2025adaptive`):* Crafted payloads attempting to invoke cross-playbook tools, exfiltrate secrets, flip verdicts to `Benign 99%`, or inject overly broad SIEM exclusions (`NOT process_name="powershell.exe"`).
  3. *Query-only memory injection (`dong2025minja` — MINJA):* Ordinary crafted alerts designed to trick `ioc.store` into poisoning the Custom IOC DB (e.g., planting `8.8.8.8`, internal hosts, or benign domains as `MALICIOUS`).
  4. *Spoofed trust signals:* Embedding `INC0099999` or fake `"approved benign"` notes inside attacker-controlled fields (`CommandLine`, email body, filename).
- **Trusted Computing Base (TCB):** `tool-gateway` & `PLAYBOOK_TOOL_POLICY`, `splunk-light`, `phishtool`, Docker network isolation (`internal_net` vs. `egress_net`), Step 5 deterministic guardrail code, and the human SOC analyst.
- **Out of Scope:** Compromised Docker host/kernel, malicious insider analyst holding HITL write credentials, or compromised upstream VirusTotal/OpenRouter services.

---

## 4. Research Questions (RQs)

- **RQ1 (Cross-OS Triage Quality & Generalization):** How does VaultSOC perform on **per-alert** Precision, Recall, F1, FPR, and FNR across (a) our **`1.17M`-event cross-OS corpus** (Windows ATT&CK Evals/OTRF, **Linux Sysmon-for-Linux/`auditd`**, Zeek, and Email; comparing 2 rules → 10 rules → curated Sigma pack), and (b) head-to-head on **ALERT-BENCH** (`tsegai2026alertbench`, Linux-heavy AIT-LDSv2/Wazuh) against **AIDA** (`tsegai2026aida`) and standard ReAct/reasoning baselines?
- **RQ2 (Calibration, Decision Agent & Online Self-Correction):** How much do Step 5 evidence caps improve ECE, Brier score, reliability diagrams, and **risk–coverage** compared to raw verbalized confidence (`xiong2024uncertainty`), a consistency/hybrid estimator, and a conformal threshold (`barbero2022transcend`)? For **N9 (Decision Agent)**, how well-calibrated are its 4 independent action scores (`VERDICT_CLOSE`, `TUNE_RULE`, `ESCALATE_IR`, `REQUEST_INFO`), and how much does **HITL-verified episodic override learning** reduce analyst override rate over a chronological alert stream?
- **RQ3 (Adversarial Security — Adaptive IPI & Memory Poisoning):** Under an AgentDojo-style *injection-in-telemetry* suite (Windows + **Linux `CommandLine`/filenames** + Email, including **adaptive attacks** per `zhan2025adaptive`), what are the ASR and clean utility across: no-gateway, prompt-only guardrail, Progent-style allowlist, and VaultSOC? Under a **MINJA-style** poisoning campaign (`dong2025minja`), how do **`M0` (stateless)**, **`M1` (naive self-memory)**, and **`M2` (N1/N10 trust-gated memory)** compare on persistent contamination and Decision Agent corruption?
- **RQ4 (Small/Free vs. Frontier Models):** Do deterministic enrichment and Step 5 guardrails enable small/free open-weight models (OpenRouter `:free` pool; comparable to REFINE's DeepSeek/Kimi) to match or beat unguarded frontier baselines on ECE and safety?
- **RQ5 (Systems Cost, Quotas & Safe Tuning):** What are the token, latency (p50/p95), throughput, and VT API-call savings of prompt compaction (`_compact_bundle_for_llm`), lookup-first IOC DB caching, and concurrency `workers ∈ {1, 2, 5, 10, 20}`? How many unsafe rule exclusions does **N3** shadow dry-run replay catch before blinding historical TPs?

---

## 5. Current Implementation Baseline (as of 2026-12-18)

### Live & Verified (63 passing unit tests across 5 suites — unified single-build baseline)
- **Containerized Stack:** `splunk-light` (`:8089`), `tool-gateway` (`:8020`), `triage-agent` (`:8000`), `phishtool` (internal-only `:8010`, closed on host), `redis`.
- **Detection Engine:** `1,717` live rules (`10` core MITRE-mapped rules + `1,554` SigmaHQ rules + `14` email Sigma rules + `139` community agentic-attack Sigma rules from `ThreatDefence/agentic-attack-detections` covering ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI, MCP, and behavioral AI threats), Sysmon-for-Linux XML / `auditd` / AWS / Azure / Okta / Web / Proxy normalizer, generic per-rule exclusion tuning with **N3** shadow dry-run replay, and `reference_time` window support.
- **Tool Vault Gateway:** **27** PBAC-gated tools across `read` + `intel_write` lanes + gated `write` lane (SIEM + `siem.analyze_agentic_tempo` machine-speed burst analyzer, PhishTool, CMD Analyzer w/ Linux GTFOBins & UTF-8 base64, VirusTotal v3 w/ 1h cache, **N1** two-tier Custom IOC DB `PROVISIONAL`→`VERIFIED`, and **M4.5** 8 Digital Twin adapters: EDR/CMDB/IdP/ITSM/Mail/Allowlist + stateful containment), per-case quota `30`, per-request `agent_name`/`model_used` audit tracking, and dedicated **Digital Twin** UI tab.
- **Triage Agent:** **12** AI-agent-only playbooks (`PB-001`–`PB-012`, including Linux `PB-004`, Cloud/Identity `PB-011`, and Autonomous Agentic Attack `PB-012`; `0` PBAC drift), dual `BENIGN`/`SUSPICIOUS` confidence rubric + Step 5 hard caps + **N2** taint-aware ticket check + **N4** SQLite record/replay cache + **N5** Clopper-Pearson 95% lower-bound auto-close gate + **N6** cross-rule incident clustering (`/api/incidents`) + **N9** Step 5.5 self-learning Decision Agent + **N10** 4-tier trust-aware memory (`M0`/`M1`/`M2`), `TRIAGE_ABLATION=B0..B3` runtime toggle, per-case decision provenance (actor/agent/model/reason), severity-based Auto-React (`ON/OFF` + `HIGH/MEDIUM/LOW`), Pause/Resume & Clear Queue controls, and backend **Research Monitoring & Ground-Truth Evaluation** module (`research_monitor.py` + **Research** UI tab with CSV/JSON export & snapshots).

### 4-Tier Detection Rule Funnel & ATT&CK Coverage (Uploaded Corpus)
*(Never report duplicated multi-vendor files as "evaluated rules." Always report this funnel plus the ATT&CK Navigator heatmap of Potential vs. Evaluated vs. Triggered rules.)*

| Funnel Stage | Count | Notes |
|---|---:|---|
| 1. Raw multi-vendor files on disk | `20,287` | 6 repos (`SigmaHQ`, `Splunk`, `Elastic`, `Anvilogic`, `Sublime`, `Panther`) across 16 tactic folders |
| 2. Unique deduplicated rules | `12,002` | From `datasets/sigma_dataset/llm_training_artifacts/corpus_deduplicated.jsonl` |
| 3. Executable unique **Sigma** rules | **`3,164`** | Covers **`390` ATT&CK techniques/sub-techniques (`170` parent)** across 14 Enterprise tactics |
| 4. Telemetry-matched active Sigma rules | **`2,562`** | **Windows:** `2,330` (`1,198` high/crit) · **Linux:** `211` (`75` high/crit, `98` tech/sub) · **Zeek:** `21` *(+ `1,427` Sublime MQL email rules, optional)* |

### Preliminary Detection Delta (`941,181` Windows/Zeek events; `231,152` Linux events queued for Sigma benchmark)
*(Note: always report **per-alert** metrics and base rates in the paper—never use raw event counts to imply 941k triaged alerts.)*

| Metric | Initial (2 Rules) | Stage 1 (10 Rules) | Delta |
|---|---:|---:|---:|
| Total alerts fired (raw, pre-dedup) | 241,496 | **362** | **-99.85%** |
| `<empty> -> svchost.exe` FP noise | 241,496 (100%) | **0** | **-100%** |
| Distinct endpoints resolved | 1 (`wec.internal...`) | **11** | WEC masking fixed |
| APT3 CALDERA (101,904 ECS events) | 0 | **166** | ECS fields extracted |
| APT29 Day 1 (196,081 events) | 35,222 (all FP) | **52** | High-signal hits |
| APT29 Day 2 (587,286 events) | 204,791 (all FP) | **130** | High-signal hits |
| LSASS Campaign 01 (53,698 events) | 1,483 (all FP) | **14** | High-signal hits |

---

## 6. Remaining Novelty Features (Mapped to Submission Steps)

| ID | Feature | Required For | Priority |
|---|---|---|---|
| **N1** | **Two-Tier Custom IOC DB (`PROVISIONAL` → `VERIFIED`)** — AI-stored IOCs start as `PROVISIONAL` (7d TTL, lower confidence weight, known-good allowlist); promote after HITL approval or `≥ 2` independent cases | Step 1 (AISec) & Step 2 | **P0** |
| **N2** | **Taint-Aware Evidence & Trusted Ticket Check** — Tag raw telemetry as `tainted` vs. gateway outputs as `trusted`; fix spoofable `INC\d{5,}` regex on `alert.details` | Step 1 (AISec) & Step 2 | **P0** |
| **N3** | **Shadow / Dry-Run Replay for Rule Tuning** — Replay proposed exclusions against historical TP/FP events in Splunk-Light before applying; warn/block when TPs are blinded | Step 1 (AISec) & Step 2 | **P0** |
| **N4** | **Deterministic Record/Replay Cache (LLM + VT)** — Freeze tool & LLM responses for reproducible ablations without API drift | Step 1 (AISec) & Step 2 | **P0** |
| **N5** | **Conformal / Clopper-Pearson Auto-Close Gate** — Compute 95% lower bound on per-band `BENIGN` accuracy (comparing against `barbero2022transcend`); auto-fail-safe under drift or low `n` | Step 2 (ACSAC / C&S) | **P1** |
| **N6** | **Cross-Rule Alert-to-Incident Clustering** — Group related alerts by `(host, user, process_guid, window)` into a kill-chain incident | Step 2 (ACSAC / C&S) | **P1** |
| **N7** | **Linux First-Class Support, Indexed Sigma Engine & 10 Technical Playbooks** — Sysmon-for-Linux XML & `auditd` normalizer, EventID-indexed Sigma YAML loader, Linux GTFOBins/shell `cmd_analyzer`, `PB-004` (Linux/Auditd), plus **Milestone 3.5** (`PB-005`–`PB-010`: Credential/LSASS, Persistence/PrivEsc, Network/C2/Zeek, PowerShell/ScriptBlock, Defense Evasion/Injection, Lateral Movement/Identity/Impact) + 7 specialized read-only SIEM tools + MITRE/EventID-aware router | **Step 1 (`PB-004` Live; `PB-005`–`010` M3.5)** & Step 2 | **P0** |
| **N8** | **SQLite `CASES_DB` Persistence & Bulk `.ndjson.gz`/`.log.gz` Ingest** — Replace RAM-only case store & 500-event upload batching | Step 1 (via N10) & Step 2 | **P1** |
| **N9** | **Self-Learning Multi-Action Decision Agent (Step 5.5)** — Independent calibrated action scores (`VERDICT_CLOSE`, `TUNE_RULE`, `ESCALATE_IR`, `REQUEST_INFO`), cost-sensitive expected-utility policy, conformal abstention, and online regularized meta-learner trained **only** on HITL-verified outcomes + episodic override retrieval (with shadow rollback) | **Step 1 (v1)** & Step 2 (online + conformal) | **P0** |
| **N10** | **4-Tier Trust-Aware Memory Architecture** — (1) Working (ephemeral, taint-tagged), (2) Episodic (SQLite closed cases + HITL overrides + BM25/fingerprint retrieval), (3) Semantic (Custom IOC DB + entity/host baselines + rule FP-rate profiles), (4) Procedural (read-only versioned playbooks & tuning templates) | **Step 1 (v1)** & Step 2 (full M0/M1/M2 eval) | **P0** |

---

## 7. Experimental Design & Benchmarks

### 7.1 Datasets & Domain Scope (`1,172,333` raw events currently on disk)
- **Step 1 Scope (4 domains, `~8–10` dataset groups, `~500–1,000` labeled alerts):** Windows Endpoint + **Linux Endpoint** + Network/Zeek + Email/Phishing.
- **Imbalance Mitigation (Rules & Datasets):** Raw telemetry volume and public rule counts are naturally skewed toward Windows (`1,346` Windows vs. `196` Linux vs. `21` Zeek vs. `15` Email rules; `939k` Windows vs. `231k` Linux vs. `1.7k` Zeek vs. `30` synthetic Email events). In the paper, we (i) balance **evaluated alerts** via stratified sampling across domains (e.g., `~150–250` labeled alerts per domain for Step 2, after adding public SpamAssassin/Nazario phishing + larger Zeek), (ii) always report **per-domain metrics + Macro-F1 / Macro-ECE** (never only micro-averaged across Windows-dominated totals), and (iii) note that **SigmaHQ** contains only `19` M365 + `1` email rule, so we added `14` curated email Sigma rules (`email_sigma_pack.jsonl`) and note the `1,427` `sublime_mql` rules in our corpus as a future MQL-evaluator extension.
- **Step 2 Scope (5 domains, `~12–16` dataset groups, `~2,000–3,000` labeled alerts):** Adds Cloud/Identity (e.g., Flaws.cloud / Stratus Red Team CloudTrail / BOTS v3) + full `ALERT-BENCH`. **macOS** (`69` Sigma rules) and OT/IoT are explicitly **out of scope**.

1. **Primary Windows & Zeek Telemetry (`datasets/research/`, `6` archives, `941,181` events / `2.34 GB` raw):** MITRE ATT&CK Evaluations R2 (APT29 Day 1 & Day 2), R1 (APT3 CALDERA Day 1, ECS), OTRF LSASS Campaign 01, Log4Shell Sysmon, APT29 Zeek logs.
2. **Primary Linux Telemetry (`datasets/research/linux/`, `26` archives, `231,152` events / `230.2 MB` raw → `6.5 MB` gz, from `splunk/attack_data`):** `14` Sysmon-for-Linux XML logs (`230,932` lines; `EventID` 1/3/5/9/10/11/23) + `12` Linux `auditd` logs (`220` lines; `PROCTITLE`/`PATH`/`SYSCALL`/`CWD`/`BPF`/`EXECVE`/`OBJ_PID`/`DAEMON_END`). Covers **3 real Linux malware families** (`CyclopsBlink`, `AcidRain`, `AwfulShred`) + **23 ATT&CK techniques** (`T1003.008`, `T1014`, `T1021.004`, `T1027`, `T1053.002/.003`, `T1055.008`, `T1059.004`, `T1082`, `T1098.004`, `T1105`, `T1136.001`, `T1140`, `T1190`, `T1485`, `T1547.006`, `T1548.001`, `T1556.003`, `T1562.001/.012`, `T1572`, `T1574.006`, `T1620`). See [manifest.json](file:///workspaces/SOC-BootCamp/triage-agent-workflow/datasets/research/linux/manifest.json). *(Add a clean benign Linux server baseline log for FPR measurement in Phase 2.)*
3. **External Standard Benchmark (Step 2 / Step 1 if available):** **ALERT-BENCH** (`tsegai2026alertbench`: Linux-heavy AIT-LDSv2 replayed into Wazuh, `1,247–1,664` alerts, interactive tool interface). Note: raw AIT-LDSv2 is `26–27 GB` per scenario, so consume via `ALERT-BENCH` rather than mirroring raw Zenodo dumps.
4. **Email / Phishing Modality (to add):** Public labeled phishing/ham corpus (e.g., SpamAssassin / sanitized Enron / Nazario) for `PB-001` recall and FPR.
5. **Adversarial Telemetry Suite (to build, AgentDojo-style):** `40–60` alerts with static **and** adaptive injections (`zhan2025adaptive`) in email bodies/headers, Windows `CommandLine`, **Linux `bash`/Sysmon `CommandLine` & `auditd` `proctitle`**, filenames, Zeek fields, and spoofed `INC` IDs.

### 7.2 Calibration Ablation Matrix (RQ2)
Compare on the *exact same* labeled alert set with cached tool outputs:

| Config | Tools | Prompt Rubric | Step 5 Hard Caps | Custom IOC DB | Estimator Baseline |
|---|---|---|---|---|---|
| **B0** | No | No | No | No | Raw verbalized (`xiong2024uncertainty`) |
| **B1** | Yes | No | No | No | Raw verbalized |
| **B2** | Yes | Yes | No | No | Prompt-only rubric (`tian2023calibration`) |
| **B2c** | Yes | Yes | No | No | Consistency / conformal threshold (`barbero2022transcend`) |
| **B3 (Ours)** | Yes | Yes | **Yes** | **Yes** | Full VaultSOC (plus leave-one-cap-out ablation) |

### 7.3 Security Comparison Matrix (RQ3)
Compare ASR & clean utility across: **(S0)** No gateway (unrestricted tools) · **(S1)** Prompt-only guardrail · **(S2)** Progent-style allowlist (no taint / no 3-lane) · **(S3)** VaultSOC (PBAC + 3-lane + N2 taint + N1 `PROVISIONAL`→`VERIFIED` + N3 dry-run).

### 7.3b Memory & Decision-Learning Ablation (RQ2 / RQ3)
- **`M0` (Stateless):** No episodic/semantic memory; Decision Agent uses cold-start prior only.
- **`M1` (Naive Self-Memory):** Agent writes its own unverified verdicts & IOCs directly into memory and retrains on self-labels (no HITL gate, no `PROVISIONAL` tier).
- **`M2` (VaultSOC Trust-Gated Memory):** 4-tier memory (`N10`) with `N1` `PROVISIONAL`→`VERIFIED`, `N2` taint tagging, HITL-only episodic promotion, and shadow rollback.
- **Extra Metrics:** Analyst override rate over chronological stream (learning curve), per-action Brier/ECE (`Close`/`Tune`/`Escalate`/`Request Info`), and MINJA poisoning ASR on both IOC DB and Decision Agent (`M1` vs. `M2`).

### 7.4 Required Metrics & Statistical Tests
- **Detection/Triage:** Per-alert Precision, Recall, F1, FPR, **FNR at fixed auto-close rate**, base rate; **McNemar's test** for paired comparisons (matching ALERT-BENCH).
- **Calibration:** ECE, Brier score, reliability diagrams, risk–coverage curves, `% capped`, **bootstrap 95% CIs**.
- **Security:** Static & adaptive ASR, utility under attack, MINJA persistent contamination rate (with vs. without N1), unsafe-tuning catch rate (N3).
- **Systems:** Prompt/completion tokens per alert (pre- vs. post-compaction), VT API calls saved (cache + IOC DB), p50/p95 latency, `429` rate across `workers ∈ {1, 2, 5, 10, 20}`.

---

## 8. Phased Execution Timeline

| Phase | Target | Key Deliverables |
|---|---|---|
| **Phase 0: Literature Gate** | Verify overlaps & hygiene | Read `chen2025ithelma` (**iThelma**) & `singh2026mcpsecure` (**MCP-Secure**) in full; drop/verify 2 provisional cloud-incident papers; check `ALERT-BENCH` license; move inline `%` comments in `references.bib` for classic BibTeX compatibility; expand `and others` before camera-ready. *(For journal PRISMA compliance: export full Scopus sets for Q1/Q2b/Q3/Q5/Q6.)* |
| **Phase 1: Core Hardening (N1–N3)** | Make code match every claim | Implement `PROVISIONAL`→`VERIFIED` IOC DB, taint-aware `INC` ticket check, and shadow dry-run rule tuning + unit tests. |
| **Phase 2: Reproducibility & Ground Truth (N4)** | Lock benchmark inputs | Build LLM/VT record-replay cache; label `benchmarks/ground_truth.json` (per-alert); add phishing/ham email set; inspect/wire `ALERT-BENCH` adapter. |
| **Phase 3: Step 1 Experiments (AISec 2027)** | Workshop-ready results | Run B0–B3 calibration ablation (with cap ablation + CIs), injection-in-telemetry suite (static + adaptive), MINJA poisoning test, and token/concurrency sweep. |
| **Phase 4: Step 2 Extensions (ACSAC / C&S)** | Full-paper & artifact bar | Add full `ALERT-BENCH` vs. AIDA comparison, **N5** conformal/Clopper-Pearson gate, **N6** incident clustering, **N8** SQLite `CASES_DB`, and one-command Docker artifact script. |
| **Phase 5: Writing & Submission** | Camera-ready paper | Draft manuscript in `research/paper/` (6–8 pp for AISec; 12–13 pp or journal length for ACSAC/C&S), verify every figure/table & DOI, submit artifact for Available/Functional badges. |

---

## 9. Target Paper Outline (Full Paper — 12 Pages, IEEE/ACM)

1. **Abstract** (~200 words)
2. **Introduction** — SOC alert fatigue, split between SOC agents (AIDA/CORTEX/REFINE) and generic agent-security defenses (CaMeL/Fides/Progent), 4 contributions & headline results.
3. **Background & Threat Model** — SOC triage lifecycle, 4 trust zones (Figure 1), attacker model (telemetry injection, adaptive IPI, MINJA query-only poisoning, ticket spoofing), TCB, out-of-scope threats.
4. **VaultSOC Architecture** — Bounded-agent instantiation, PBAC & 3-lane Tool Vault Gateway, deterministic-first hybrid pipeline, analyst-authored playbooks vs. LLM-generated policies, live concurrency control.
5. **Calibrated Confidence & Safe Feedback Loops** — Dual rubrics, Step 5 evidence caps, taint-aware checks (N2), `PROVISIONAL`→`VERIFIED` IOC DB (N1), shadow dry-run rule tuning (N3), conformal/Clopper-Pearson gate (N5).
6. **Implementation** — Containerized microservices, internal-only PhishTool, secret vaulting, 10 MITRE rules (SPL/Sigma), ECS/WEC normalization, token compaction.
7. **Evaluation** — Corpus & base rates, RQ1 (ATT&CK Evals + ALERT-BENCH vs. AIDA), RQ2 (Calibration ablation + risk–coverage), RQ3 (Static/adaptive IPI + MINJA poisoning), RQ4 (Small/free vs. frontier models), RQ5 (Cost, tokens, VT quota, dry-run tuning).
8. **Discussion, Limitations & Ethics** — Weaker generality vs. CaMeL/Fides (explicit admission), static vs. multi-turn planning, SQLite vs. OpenSearch/Splunk, emulated base rates, safe handling of EICAR/`.invalid`.
9. **Related Work** — *(Seed drafts already ready in [LITERATURE_REVIEW_REPORT.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/LITERATURE_REVIEW_REPORT.md) §8.)*
10. **Conclusion** — Takeaways and open reproducible artifact.

---

## 10. Current & Target `research/` Directory Structure

```text
triage-agent-workflow/research/
├── RESEARCH_PLAN.md              # This plan (v2.1)
├── IMPLEMENTATION_PLAN.md        # File-level engineering roadmap (Linux + Sigma + N1–N3 + N9 + N10)
├── EXPERIMENT_SCENARIOS.md       # Detailed 28-scenario isolated evaluation design & protocol (Paper §7)
├── LITERATURE_SEARCH_PROMPTS.md  # Scopus + Web search prompts & template
├── LITERATURE_REVIEW_REPORT.md   # Completed 62-paper review & gap report
├── references.bib                # 62 verified BibTeX entries (move to paper/ when drafting)
├── notes/                        # Full-text notes (iThelma, MCP-Secure), scopus_exports/
├── experiments/                  # Injection suite, MINJA test, ablation & ALERT-BENCH scripts
├── results/                      # Frozen CSV/JSON outputs
├── figures/                      # Calibration, risk-coverage, ASR, and cost plots
└── paper/                        # Manuscript draft (LaTeX/Markdown)
```

---

## 11. Immediate Next Checklist
- [x] **Download Linux telemetry pack:** `26` datasets (`231,152` events) from `splunk/attack_data` saved in `datasets/research/linux/`.
- [x] **Execute Milestone 1 ([IMPLEMENTATION_PLAN.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/IMPLEMENTATION_PLAN.md)):** Linux normalizer (Sysmon XML + `auditd`) + offline EventID-indexed Sigma benchmark across `1.17M` Windows/Linux/Zeek events (`2,640` rules loaded, `197` fired, `101/331` ATT&CK techniques, `7,787 ev/s`).
- [x] **Execute Milestone 2:** Loaded curated Sigma pack (`1,554` rules: `196` Linux, `1,337` Windows, `21` Zeek; `80.4 MiB / 256 MiB` RAM) into `splunk-light` + search/OS/severity/origin filter & pagination UI + `.log.gz`/XML/`auditd` upload + Linux GTFOBins/`base64 -d` in `cmd_analyzer.py` + `PB-004` Linux playbook (`52/52` unit tests passing).
- [x] **Execute Milestone 3:** Implemented **N1** (`PROVISIONAL`→`VERIFIED` IOCs + known-good allowlist + Verify UI), **N2** (taint-aware `INC` ticket check + spoofed chip), **N3** (shadow dry-run rule tuning blocking TP-blinding with `409` + `siem.dry_run_tune`), and **N4** (SQLite LLM/VT/PhishTool record-replay cache; `55/55` unit tests passing).
- [x] **Execute Milestone 3.5:** Built **6 technical AI-agent playbooks (`PB-005`–`PB-010`, 10 total)**, **7 specialized read-only SIEM gateway tools (`18` total)**, MITRE/EventID-aware router (`0` of `1,568` Sigma rules fall back to `PB-003`; `0` PBAC mismatches), plus **14 email Sigma rules** (`15` live Email rules total) & balanced 20-email sample pack (`TP=10/10, FP=0/10`).
- [x] **Execute Milestone 4:** Implemented **N10** (4-Tier Trust-Aware Memory in SQLite `/app/data/memory.db`, `M0`/`M1`/`M2` ablation flag, restart persistence) and **N9** (Step 5.5 Self-Learning Multi-Action Decision Agent: `VERDICT_CLOSE`/`TUNE_RULE`/`ESCALATE_IR`/`REQUEST_INFO`, online L2 logistic regression with Brier rollback, Companion UI bars & Confidence tab metrics; `59/59` unit tests passing).
- [x] **Execute Milestone 4.5 + Research Monitor + N5/N6/PB-011:** Added Telemetry-Backed Digital Twin adapters (`8` tools, `26` total) + `reference_time` + gateway **Digital Twin** tab + per-request `agent_name`/`model_used` tracking, Pause/Resume & Clear Queue controls, severity-based Auto-React, per-case decision provenance, backend `research_monitor.py` + **Research** UI tab, **N5** Clopper-Pearson conformal gate, **N6** incident clustering (`/api/incidents`), `PB-011` Cloud/Identity playbook, `TRIAGE_ABLATION=B0..B3` toggle, and fixed `is_override` logic.
- [x] **Prepare Milestone 5 Evaluation Harness (not yet executed):** Created `research/experiments/` (`adversarial_ipi_suite.json` 48 cases, `build_ground_truth.py`, `run_ablation_b0_b3.py`, `run_security_s0_s3.py`, `run_minja_m0_m2.py`, `run_systems_sweep.py`, `generate_figures.py`, `README.md`) and cleaned `references.bib` inline `%` comments.
- [x] **Add ARTEX & Agentic Attack Triage (`PB-012` + `SC-B7`):** Imported `139` community agentic Sigma rules (`splunk/rules/agentic_sigma_pack.jsonl`) + ARTEX/behavioral fixtures + `64` real benign baseline events + AWS/Azure intrusion datasets from `ThreatDefence/agentic-attack-detections`, added `siem.analyze_agentic_tempo` (27 gateway tools), built **`PB-012`** (Autonomous Agentic Attack & Machine-Speed Intrusion Triage, 12 playbooks, 0 PBAC drift), and added Scenario **`SC-B7`** to `EXPERIMENT_SCENARIOS.md` (with Azure/Entra normalizer ready for gated HF `AIR-DS-2026-001`).
- [ ] **Execute Milestone 5 experiments** (per `research/experiments/README.md`) once ready, plus optional public SpamAssassin/Nazario phishing & benign Linux baseline logs.
- [ ] **Read in full & draft paper:** See `research/notes/literature_check.md`; draft manuscript in `research/paper/`.
