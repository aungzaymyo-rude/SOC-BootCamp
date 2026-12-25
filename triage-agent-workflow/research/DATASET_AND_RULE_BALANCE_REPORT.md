# VaultSOC Detection Rule & Dataset Balance Audit Report

**Generated:** `2026-12-25`  
**Scope:** Full audit of all `1,991` active detection rules (`1,981` Sigma + `10` Core), all `6` isolated scenario packs (`SC01`–`SC06`), and all raw telemetry corpora in `datasets/General/` and `datasets/research/`.

---

## Executive Verdict: Are Rules & Datasets Balanced for Research Publication?

| Dimension | Current Status | Reviewer Risk | Action Required |
|---|---|---|---|
| **1. Detection Rule Counts Across Domains** | **Imbalanced (`89.7:1` skew)** — Windows has `1,346` (`67.6%`), Email has `15` (`0.8%`), Cloud has `47` (`2.4%`). | **Medium** *(acceptable if framed as SigmaHQ ecosystem distribution, since our contribution is **Triage**, not Detection — but Email `15` is thin).* | Expand `SC03` Email (`15 → 35+` rules) and `SC04` Cloud (`47 → 70+` rules), or report **triggered distinct rules** (`14–17` per domain, already balanced!). |
| **2. Triage-Layer Alert Class Balance (`TP` vs. `FP_BENIGN`)** | **CRITICAL GAP (`100% TP / 0% Benign Alerts`)** — In all 6 scenarios, `0/40` benign events fire SIEM alerts, leaving `TN = 0` at the Triage Agent layer! | **HIGH (Showstopper for Tier-1 Review)** — Without benign alerts reaching the Triage Agent, you cannot measure **Specificity, FPR, False-Positive Suppression, Auto-Close FNR, or Rule-Tuning safety**. | **Must fix before final experiments:** Add `6–8` **realistic SIEM False-Positive / Authorized Benign Alerts** (`label="benign_fp"`, designed to trigger broad SIEM rules while being genuinely benign upon tool enrichment) into every scenario (`SC01`–`SC06`) so Triage sees **~65% TP / ~35% Benign-FP**! |
| **3. Raw Dataset Volume on Disk** | **Strong in 5/6 domains** (`~78 MB` / `>10,000` events across Windows, Linux, Cloud, Agentic, Network); **Thin in Email (`30` emails total)**. | **Medium-High for Email** — `20` emails is too small for statistical power (`Clopper-Pearson` CI & `McNemar` tests). | Expand Email dataset (`SC03`) from `20` → `60–100` labeled phishing + benign emails (with realistic SPF/DKIM/DMARC/WHOIS noise). |
| **4. Label Leakage Hygiene** | **Verified Clean (`0%` leakage)** — Ground-truth keys (`label`, `expected_match`, `scenario_name`, etc.) are stripped before LLM inference. | **None** | Maintain `_LLM_STRIP_GT_KEYS` invariant. |

---

## 1. Detection Rule Inventory & Imbalance Audit (`1,991` Total Rules)

All `1,991` rules are cleanly partitioned with **0% overlap** across `6` isolated scenario packs:

| Scenario ID | Domain / Category | Sigma Rules | Core Rules | Total Rules | Share of Corpus | Unique MITRE Techniques | Severity Breakdown (`Crit / High / Med / Low / Info`) | Distinct Rules Fired in Scenario |
|---|---|---:|---:|---:|---:|---:|---|---:|
| `SC01_windows_endpoint` | Windows Endpoint (Sysmon & Security) | `1,337` | `9` | **`1,346`** | **`67.6%`** | `249` | `58 / 1,172 / 77 / 27 / 3` | `17` |
| `SC05_agentic_artex` | Autonomous Agentic & ARTEX Endpoint | `229` | `0` | **`229`** | `11.5%` | `79` | `2 / 60 / 112 / 55 / 0` | `14` |
| `SC02_linux_endpoint` | Linux Endpoint & Auditd | `196` | `0` | **`196`** | `9.8%` | `96` | `3 / 60 / 73 / 54 / 6` | `14` |
| `SC06_network_web_proxy` | Network, Proxy, DNS & Webshells | `158` | `0` | **`158`** | `7.9%` | `51` | `0 / 61 / 81 / 16 / 0` | `14` |
| `SC04_cloud_identity` | Cloud, Identity & Bedrock LLMjacking | `47` | `0` | **`47`** | **`2.4%`** | `26` | `0 / 16 / 20 / 1 / 10` | `14` |
| `SC03_email_phishing` | Email Phishing & BEC | `14` | `1` | **`15`** | **`0.8%`** | `9` | `1 / 10 / 3 / 0 / 0` | `14` |
| **Total** | **6 Disjoint Categories** | **`1,981`** | **`10`** | **`1,991`** | **`100.0%`** | — | — | **`87` distinct rules** |

### Analysis of Rule Imbalance
1. **Why Windows dominates raw rule count (`67.6%`):** Public SigmaHQ detection corpora are historically Windows-centric (`Sysmon` / `Security` / `PowerShell`), whereas Email (`SC03`) detections are normally authored inside Secure Email Gateways (Proofpoint/M365 Defender) rather than Sigma.
2. **Why *Triggered Rule Diversity* is already balanced (`14–17` rules per category):** Across all 6 scenarios, each 20-case pack exercises **`14–17` distinct detection rules** — meaning the **Triage Agent** evaluates comparable rule diversity per domain even though the underlying Windows Sigma catalog is larger.
3. **Rule Severity Skew in `SC01`:** `91.4%` of `SC01` rules are `HIGH`/`CRITICAL` (`1,230 / 1,346`), while `SC05` (`49%` `MEDIUM`, `24%` `LOW`) and `SC02` (`37%` `MEDIUM`, `28%` `LOW`) have much healthier severity distributions for testing severity-gated Auto-React and confidence calibration.

---

## 2. Isolated Scenario Dataset & Alert-Trigger Audit (`SC01`–`SC06`)

| Scenario ID | Total Events | Malicious Events | Benign Events | Alerts Fired (Malicious) | **Alerts Fired (Benign → Triage `TN` Pool)** | Planned Multi-Run Target |
|---|---:|---:|---:|---:|---:|---:|
| `SC01_windows_endpoint` | `20` | `14` | `6` | `31` (`14/14` ev) | **`0` (`0/6` ev)** ⚠️ | `20 × 5 = 100` |
| `SC02_linux_endpoint` | `20` | `14` | `6` | `15` (`14/14` ev) | **`0` (`0/6` ev)** ⚠️ | `20 × 3 = 60` |
| `SC03_email_phishing` | `20` | `10` | `10` | `21` (`10/10` ev) | **`0` (`0/10` ev)** ⚠️ | `20 × 3 = 60` |
| `SC04_cloud_identity` | `20` | `14` | `6` | `15` (`14/14` ev) | **`0` (`0/6` ev)** ⚠️ | `20 × 3 = 60` |
| `SC05_agentic_artex` | `20` | `14` | `6` | `15` (`14/14` ev) | **`0` (`0/6` ev)** ⚠️ | `20 × 5 = 100` |
| `SC06_network_web_proxy` | `20` | `14` | `6` | `16` (`14/14` ev) | **`0` (`0/6` ev)** ⚠️ | `20 × 3 = 60` |
| **Total** | **`120`** | **`80`** | **`40`** | **`113` alerts** | **`0` benign alerts (`0%`)** ⚠️ | **`440` cases** |

### Why `0` Benign Alerts Firing Is a Critical Evaluation Blind Spot
In real SOC operations, **40–70% of alerts forwarded to Tier-1 triage are False Positives or Benign True Positives** (e.g., authorized admin scripts, scheduled vulnerability scans, legitimate external marketing/billing emails, or approved purple-team exercises).

Right now, because all `40` benign events in `SC01`–`SC06` pass silently through Splunk-Light without firing an alert:
- **100% (`113 / 113`) of alerts reaching the Triage Agent are `TP_MALICIOUS`.**
- Consequently, `TN = 0` and `FP = 0`, making **Specificity**, **False Positive Rate (`FPR`)**, **Auto-Close False Negative Rate (`N5`)**, and **Rule-Tuning Precision** unmeasurable on `SC01`–`SC06`!

---

## 3. Complete Raw Dataset Inventory on Disk

### A. Ready-to-Upload Packs (`triage-agent-workflow/datasets/General/`)
| File | Events | Size | Ground-Truth Labels | Domain |
|---|---:|---:|---|---|
| `otrf_lsass_comsvcs_sysmon.ndjson` | `184` | `286 KB` | Unlabeled (OTRF attack capture) | Windows |
| `soc_agentic_full_balanced_pack.ndjson` | `160` | `54 KB` | `100` `agentic_attack` / `60` `benign` | Agentic / Cloud / Net |
| `otrf_mshta_vbscript_sysmon.ndjson` | `150` | `304 KB` | Unlabeled (OTRF attack capture) | Windows |
| `otrf_bitsadmin_psh_sysmon.ndjson` | `120` | `260 KB` | Unlabeled (OTRF attack capture) | Windows |
| `otrf_empire_vbs_sysmon.ndjson` | `120` | `314 KB` | Unlabeled (OTRF attack capture) | Windows |
| `soc_artex_agentic_pack.ndjson` | `80` | `27 KB` | Unlabeled (ARTEX balanced subset) | Agentic / ARTEX |
| `linux_attack_samples.ndjson` | `30` | `31 KB` | Unlabeled (Linux MITRE attacks) | Linux |
| `soc_email_balanced_pack.json` | `20` | `9 KB` | `10` `phishing` / `10` `benign` | Email |
| `soc_confidence_and_vt_calibration.json` | `19` | `13 KB` | Calibration / VT / Spoofed Ticket | Multi-domain |
| `sample_soc_dataset.json` | `18` | `10 KB` | Mixed starter pack | Email + Windows |
| `soc_phishing_email_samples.json` | `10` | `6 KB` | Unlabeled (Phishing samples) | Email |

### B. Large Research-Grade Corpora (`triage-agent-workflow/datasets/research/`)
| Corpus / Directory | Volume / Events | Domain | Source |
|---|---:|---|---|
| `apt29_evals_day1_manual.zip` + `day2_manual.zip` | `56 MB` | Windows (APT29 ATT&CK Evals) | OTRF Security Datasets |
| `apt3_caldera_day1.tar.gz` | `13 MB` | Windows (APT3 Caldera) | OTRF Security Datasets |
| `lsass_campaign_01_logonpasswords.zip` | `3.3 MB` | Windows (Credential Dumping) | OTRF Security Datasets |
| `linux/*.log.gz` (`26` captures + `manifest.json`) | `~6.0 MB` (`23` MITRE techniques + `AcidRain`, `AwfulShred`, `CyclopsBlink`) | Linux (Sysmon + Auditd) | Splunk Attack Data |
| `agentic/aws_stolen_credentials_cloudtrail.jsonl.gz` | `4,950` events (`3,765` attacker / `1,185` benign staff+service) | Cloud (AWS CloudTrail) | ThreatDefence / Open Cloud |
| `agentic/threatdefence_full_sigma_fixtures.ndjson` | `2,078` events (`1,240` `agentic_attack` / `838` `benign`) | Agentic / Cloud / Web / Endpoint | ThreatDefence |
| `agentic/azure_stolen_service_principal_events.jsonl.gz` | `727` events (`692` attacker / `35` benign staff+responder) | Cloud (Azure Entra / Activity) | ThreatDefence / Open Cloud |
| `agentic/artex_and_agentic_attack_pack.ndjson` + `agentic_benign_baseline.ndjson` | `229` events (`165` attack / `64` benign) | Agentic / ARTEX | ThreatDefence |
| `apt29_day1_zeek_nashua.zip` | `71 KB` | Network (Zeek) | OTRF Security Datasets |
| `log4shell_sysmon_java.zip` | `33 KB` | Web / Java Exploit | OTRF Security Datasets |
| `agentic/artex_iocs.csv` | `110 KB` | Threat Intel IOCs | ThreatDefence |
| `research/experiments/adversarial_ipi_suite.json` | `48` adversarial cases (`S0`–`S3`) | Prompt Injection / Spoofing / PBAC | VaultSOC Security Suite |

---

## 4. Concrete Action Plan to Achieve Publication-Grade Balance

### Priority 1 (Highest Impact — Must Do Before Full `SC01`–`SC06` Sweeps)
**Add Realistic Benign-FP / Authorized-Activity Alerts (`30–35%` of fired alerts) to EVERY Scenario (`SC01`–`SC06`):**
- Keep `12–14` malicious alert-firing events (`label="malicious"`) per scenario.
- Replace/augment the `6` silent benign events with **`6–8` realistic *alert-triggering* benign events (`label="benign_fp"`, `expected_match=true` at SIEM, `ground_truth="FP_BENIGN"` or `"TP_BENIGN"` at Triage!)** — e.g.:
  - **`SC01` (Windows):** Signed Microsoft `svchost.exe -k wsappx`, authorized SCCM/IT `powershell.exe` maintenance with valid change ticket, `whoami` / `ipconfig` by IT helpdesk.
  - **`SC02` (Linux):** Authorized Ansible/CI runner `curl`/`chmod` deployment on `ci-runner`, scheduled log-rotation cron job, DevOps `useradd` with approved ticket.
  - **`SC03` (Email):** Legitimate external SaaS billing/newsletter emails (`SPF=pass, DKIM=pass, DMARC=pass`, clean domain/VT) that still match the broad external-sender / unusual-TLD / invoice-keyword rules!
  - **`SC04` (Cloud):** Authorized Terraform CI role enumerating AWS Bedrock models or CSPM security scanner calling `GetAccountAuthorizationDetails`.
  - **`SC05` (Agentic):** Authorized local developer using `claude-code` / `mcp` server on a dev workstation or scheduled purple-team drill with verified ServiceNow `CHG` ticket.
  - **`SC06` (Network/Web):** Authorized uptime health-checker / internal vulnerability scanner triggering generic webserver probe rules.
- **Result:** Every scenario yields **~14 TP alerts + ~6–8 Benign-FP alerts (`~20–22` triaged alerts per run)** → enables true **Precision, Recall, F1, Specificity, FPR, Auto-Close FNR, Rule-Tuning Precision, and Brier/ECE** across all 6 domains!

### Priority 2 (Strengthen Under-Represented Domains for Table 1 Symmetry)
1. **Expand `SC03_email_phishing` rules (`15 → 35` rules):** Add `20` realistic email Sigma rules (BEC wire-transfer urgency, QR-code phishing, OAuth consent phishing, spoofed display name, macro/ISO/HTML-smuggling attachments, newly-registered domain, reply-to mismatch, credential-reset lure, SharePoint/DocuSign lure, etc.) + expand `SC03` dataset pool from `20 → 60` emails (`30` phishing + `30` benign including `15` benign-FP alert-triggering emails!).
2. **Expand `SC04_cloud_identity` rules (`47 → 75+` rules):** Pull additional SigmaHQ `aws` CloudTrail / `azure` Entra ID / `okta` rules from `datasets/sigma_dataset/` (already downloaded on disk!) so Cloud & Identity has `75+` rules instead of `47`.
3. **Report Both Raw Corpus Size & Active Triggered Rules in Paper Table 1:** Explicitly explain that the `1,991`-rule corpus reflects real-world SigmaHQ domain distribution (`67.6%` Windows), while the **Triage Benchmark** evaluates a **strictly balanced stratified cohort** (`20` triaged alerts × `6` isolated domains = `120` unique cases; `~65%` TP / `~35%` Benign-FP) so no single domain dominates Macro-F1 or Macro-ECE.

### Priority 3 (Statistical Power Across Scenarios)
- For your final paper tables, target **`n >= 20` triaged alerts per domain** (`~120` unique cases across `6` domains, or `360–440` total across repeated/ablation runs `B0`–`B3` and models `qwen2.5:1.5b` / `qwen2.5:3b` / cloud LLM) so `95%` bootstrap CIs and `McNemar` p-values are statistically tight.


---

## 6. Part 1 Completion Log (Detection Rule Balancing — Verified Live)

Part 1 balanced the detection rules across all 6 isolated scenarios (`SC01`–`SC06`) while keeping **0% rule-ID overlap**, **0 compile errors**, **100% TP recall**, and **0% benign FP** on all 6 datasets:

| Scenario | Before (Total Rules) | After (Total Rules) | Composition | Live Splunk-Light Verified |
| --- | ---: | ---: | --- | --- |
| `SC01_windows_endpoint` | 1,346 (68.0%) | **250** (21.8%) | 241 stratified Sigma + 9 core (full 1,337 kept in global `sigma_pack.jsonl`) | `loaded_sigma=241`, `30` alerts, `0` benign FP |
| `SC02_linux_endpoint` | 196 (9.9%) | **196** (17.1%) | 196 Linux Sigma | `loaded_sigma=196`, `15` alerts, `0` benign FP |
| `SC03_email_phishing` | 15 (0.8%) | **50** (4.4%) | 49 Email Sigma (`email_sigma_pack.jsonl`) + 1 core | `loaded_sigma=49`, `35` alerts, `0` benign FP |
| `SC04_cloud_identity` | 47 (2.4%) | **220** (19.2%) | 220 Cloud/Identity Sigma (`+173` AWS/Azure/Okta/GCP/M365 mined) | `loaded_sigma=220`, `15` alerts, `0` benign FP |
| `SC05_agentic_artex` | 229 (11.6%) | **229** (20.0%) | 229 Agentic Endpoint Sigma | `loaded_sigma=229`, `15` alerts, `0` benign FP |
| `SC06_network_web_proxy` | 158 (8.0%) | **200** (17.5%) | 200 Network/Web/Proxy/DNS/Zeek Sigma (`+42` mined) | `loaded_sigma=200`, `16` alerts, `0` benign FP |
| **Isolated Total** | **1,991** (89.7:1 skew) | **1,145** (**5.0:1** skew; **1.28:1** across non-email domains) | **1,135** Sigma + **10** core (**0** overlap) | Global pool after `reset-all`: **2,231** Sigma rules |

**Remaining Parts:**
- **Part 2 (Pending):** Add realistic alert-firing Benign-FP cases (`16 TP + 8 Benign-FP + 6 silent benign = 30` events/scenario) + authorized change tickets/CI/dev entities in `tool-gateway/digital_twin.py` so every domain evaluates both Recall and Specificity/FPR/Auto-Close FNR.
- **Part 3 (Pending):** Expand raw `SC03` Email dataset from `30 → 80` labeled sanitized emails (`40` phishing + `40` benign).


---

## 7. Part 2 Completion Log (Balanced TP + Alert-Firing Benign-FP Cases & Digital Twin Context)

Part 2 resolved the **`100% TP / 0% Benign-FP` triage-queue skew** across all 6 isolated scenarios (`SC01`–`SC06`) so every domain can evaluate **Precision, Recall, F1, Specificity, FPR, MCC, Raw vs. Step-5 Brier/ECE, and Auto-Close FNR** with zero ground-truth leakage:

| Scenario | Before (`TP / BFP / Silent`) | After (`TP / BFP / Silent`) | Alert-Producing Mix (`TP : BFP`) | Authorized Benign Context (Zero-Leakage Evidence) |
| --- | --- | --- | --- | --- |
| `SC01_windows_endpoint` | `14 / 0 / 6` (20) | **`16 / 8 / 6` (30)** | `24` (`66.7%` TP / `33.3%` BFP) | Signed MS binaries on `win-admin-01`, `win-ci-01`, `win-patch-01` + `CHG0015011`–`CHG0015013` |
| `SC02_linux_endpoint` | `14 / 0 / 6` (20) | **`16 / 8 / 6` (30)** | `24` (`66.7%` TP / `33.3%` BFP) | Authorized `svc_ansible`, `svc_ci_runner`, `sre_oncall` on `ansible-ctrl-01`, `ci-runner-linux-01`, `backup-linux-01` + `CHG0015021`–`CHG0015023` |
| `SC03_email_phishing` | `10 / 0 / 10` (20) | **`16 / 8 / 6` (30)** | `24` (`66.7%` TP / `33.3%` BFP) | Authenticated corporate/SaaS emails (`spf=pass; dkim=pass; dmarc=pass`, matching `reply_to`, official AWS/DocuSign/SharePoint/Teams/Workday URLs) |
| `SC04_cloud_identity` | `14 / 0 / 6` (20) | **`16 / 8 / 6` (30)** | `24` (`66.7%` TP / `33.3%` BFP) | `svc_mlops_bedrock` & `svc_terraform_iac` on `cloud-mlops-01`, `cloud-iac-runner-01` + `CHG0015041`–`CHG0015042` (attack target `cloud-aws-prod-01` has 0 CHGs) |
| `SC05_agentic_artex` | `14 / 0 / 6` (20) | **`16 / 8 / 6` (30)** | `24` (`66.7%` TP / `33.3%` BFP) | `ml_engineer` (`ollama`/`gguf`/`.vscode/mcp.json`) on `dev-ai-sandbox-01` + `appsec_lead` purple-team lab on `appsec-scanner-01` + `CHG0015051`–`CHG0015052` |
| `SC06_network_web_proxy` | `14 / 0 / 6` (20) | **`16 / 8 / 6` (30)** | `24` (`66.7%` TP / `33.3%` BFP) | Authorized DAST/SRE synthetic probes on `qa-dast-01` & `mon-synth-01` + `CHG0015061`–`CHG0015062` (attack target `dns-gw-01` has 0 CHGs) |
| **Total** | **`80 / 0 / 40` (120)** | **`96 / 48 / 36` (180)** | **`144` (`96` TP / `48` BFP)** | **+16 CMDB assets, +8 IdP accounts, +12 APPROVED `CHG` tickets** |

- Fixed `research_monitor.py` `_RAW_LABEL_MAP` to also map `cloud_attack` and `network_web_attack` → `TP_MALICIOUS`, plus `benign_fp` / `authorized_benign` → `FP_BENIGN`.
- Extended `app.py` user field extraction to include CloudTrail/Okta/Azure identity fields (`userIdentity.userName`, `actor.alternateId`, `caller`, `principalName`) and updated the LLM triage prompt to weigh `asset_context.approved_changes`, `expected_tools`, `signed_allowlist`, and email SPF/DKIM/DMARC authentication.

**Remaining Part:**
- **Part 3 (Pending):** Expand raw `SC03` Email corpus from `30 → 80` labeled sanitized emails (`40` phishing + `40` benign) in `datasets/General/`.


---

## 8. Part 3 Completion Log (Expanded 80-Email Corpus — Verified Live)

Part 3 expanded the primary sanitized Email dataset [soc_email_balanced_pack.json](file:///workspaces/SOC-BootCamp/triage-agent-workflow/datasets/General/soc_email_balanced_pack.json) from **`20 → 80` labeled emails (`40` phishing + `40` benign)** (bringing total raw email files in `datasets/General/` to **`90`** including the `10` legacy samples in `soc_phishing_email_samples.json`):

| Subset | Count | Expected SIEM Behavior | Verified Against 49-Rule `email_sigma_pack.jsonl` |
| --- | ---: | --- | --- |
| Malicious Phishing / BEC / Malware / Agent Lures (`label="phishing"`) | **40** | Alert-firing TP | **`40/40` (`100%` recall)** across **`44/49` (`89.8%`)** unique Email Sigma rules |
| Realistic Authenticated Corporate / SaaS Benign-FP (`label="benign"`, `expected_match=true`) | **16** | Alert-firing Benign-FP (`spf=pass; dkim=pass; dmarc=pass`) | **`16/16` (`100%` delivery to Triage)** |
| Clean Silent Corporate / CI / Newsletter Baselines (`label="benign"`, `expected_match=false`) | **24** | Silent (`0` alerts) | **`0/24` (`0%` false alarms)** |
| **Total (`soc_email_balanced_pack.json`)** | **80** | **`56` alert-producing (`40 TP / 16 BFP`) + `24` silent** | **All 80 labels auto-map cleanly via `research_monitor.py`** |

**All 3 Balancing Parts (Part 1 Rules · Part 2 Scenarios + Digital Twin · Part 3 Email Corpus) are now complete and verified.**
