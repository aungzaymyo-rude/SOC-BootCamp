# ACIG Option A Manuscript & Experiment Plan — *VaultSOC* (Focused 3-Pillar Research Paper)

- **Target Journal:** *Applied Cybersecurity & Internet Governance* (ACIG) — Diamond Open Access (no APCs, CC BY 4.0)
- **Official Template:** [ACIG---Template-for-Authors-word-2023.docx](file:///workspaces/SOC-BootCamp/Manuscript/ACIG_OptionA/ACIG---Template-for-Authors-word-2023.docx) — **cloned directly** for every section file (preserving embedded ACIG header/footer logo graphics, page counter `1/N`, `A4` `21.00 × 29.70 cm`, margins `Top 1.75 cm · Bottom 3.50 cm · Left/Right 1.75 cm`, `Times New Roman 12 pt` justified Normal, `Title`, `Heading 1`, `Heading 2`, `Caption`, `Wypunktowanie`, `List Paragraph` `numId=6`)
- **Article Type:** Full Research Paper (**`6,006` body words** currently; ACIG limit **`6,000–8,000`** words excluding Abstract and References)
- **Spelling:** **British English** throughout prose and tables (e.g., *Centres, operationalising, optimise, defences, verbalised, organisations, organised, artefacts*)
- **Abstract & Keywords:** Kept **outside** the manuscript body per official template instructions → stored in [00_Abstract_and_Keywords_Submission_Portal.docx](file:///workspaces/SOC-BootCamp/Manuscript/ACIG_OptionA/00_Abstract_and_Keywords_Submission_Portal.docx) (`214`-word abstract ≤ `250`, `6` non-capitalised comma-separated keywords)
- **Figures & Tables:** `3` figures (`300 DPI`, **alt text** embedded via `wp:docPr/@descr`) · `10` tables (horizontal top/bottom/header borders only, **0 vertical lines**)
- **References:** **IEEE numbered** (`[1]`–`[60]`), **font size `10 pt`**, auto-numbered `List Paragraph` (`numId=6`), verified from [references.bib](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/references.bib)
- **Mandatory Disclosures:** Funding, Competing Interests, Data/Code Availability, Author Contributions, **Generative AI Use Disclosure**
- **Original Drafts:** All files in [Manuscript/sections](file:///workspaces/SOC-BootCamp/Manuscript/sections/) remain **100% untouched**.

---

## 1. Single Core Thesis (Option A — 3 Tightly Coupled Pillars)

> *Deterministic architectural gating—not prompt phrasing or larger models—is what makes LLM-based SOC alert triage secure, calibrated, and governable on adversary-authored telemetry.*

### The 3 Headline Contributions
1. **Playbook-Scoped Least-Privilege Boundary (`PBAC` + `N2` Taint Check):** Zero-credential agent + external analyst-authored Tool Vault (`read` / `intel_write` / HITL-`write` lanes) + taint-aware ticket verification.
2. **Deterministic Evidence-Capped Confidence (`Step 5`):** Dual-scale (`BENIGN` / `SUSPICIOUS`) ceilings enforced in code (`69%–99%`) outside the LLM.
3. **Trust-Gated Feedback Loops (`N1` `PROVISIONAL→VERIFIED` IOCs + `N3` Shadow-Replay Tuning):** Prevents query-only memory poisoning and unsafe detection blinding.

### Explicitly Demoted / Deferred (Keeping Paper Scope Tight)
- **Splunk-Light, 1,145 isolated rules, Digital Twin, Workbench UI, Langfuse/Netdata** → framed concisely as **Experimental Testbed** (§4.2).
- **CPU-only local SLM inference optimisation** → condensed to **one short subsection** (§4.5).
- **Step-5.5 Decision Agent (`N9`)** → deferred to **Future Work** (§6.4) until verified HITL override data (`n ≥ 30` per head) is collected.

---

## 2. Folder Map (`Manuscript/ACIG_OptionA/`)

- `ACIG---Template-for-Authors-word-2023.docx` — Official journal Word template (source shell)
- `00_Abstract_and_Keywords_Submission_Portal.docx` — Standalone Abstract (`214w`) & Keywords for ACIG portal upload
- `acig_citation_order.json` — Canonical IEEE citation registry (`[1]`–`[60]`)
- `figures/` — `fig1_vaultsoc_architecture.png`, `fig2_triage_calibration_pipeline.png`, `fig3_sc05_pilot_results.png`
- `sections/`
  1. `01_Title_Abstract_Introduction.docx` — Title + `1. Introduction` (`832w`, `2` pages)
  2. `02_Literature_Review.docx` — `2. Related Work` + Table 1 (`937w`)
  3. `03_Threat_Model_and_VaultSOC_Architecture.docx` — `3. Threat Model and Three-Pillar Architecture` + Tables 2–3, Figs. 1–2 (`1,290w`)
  4. `04_Methodology_and_Experimental_Setup.docx` — `4. Methodology and Experimental Setup` + Tables 4–5, compact §4.5 (`1,137w`)
  5. `05_Results_and_Analysis.docx` — `5. Results and Analysis` + Tables 6–9, Fig. 3 (`956w`; `SC05` pilot filled, Sessions 1–5 `[TBD]`)
  6. `06_Discussion_Governance_and_Conclusion.docx` — `6. Discussion, Cyber Governance Implications, and Conclusion` + Table 10 (`869w`)
  7. `07_Declarations_and_AI_Disclosure.docx` — Funding, Competing Interests, Data/Code, Contributions, `Generative AI Use Disclosure` (`250w`)
  8. `08_References.docx` — Auto-numbered `10 pt` IEEE References (`[1]`–`[60]`, `3` pages)

---

## 3. Detailed Experiment Execution Plan (Mapped 1-to-1 to Tables 6–9)

> Designed for **dual GitHub Codespaces** within the **240-minute (4h) maximum idle timeout** (`~30–50 min` safety buffer per session), using `--one-per-event` deduplication (`24` balanced alerts per domain = **`16` TP + `8` Benign-FP** = **`144` total cases**), strict zero-leakage (`_LLM_STRIP_GT_KEYS`), and fair **`engine=llm_only`** metrics.

### 3.1 Pre-Flight Startup Checklist (Before Every Session — `~5–10 min`)
- [ ] **Codespace B (`expert-waddle` — LLM & Observability Host):**
  ```bash
  df -h / && : > /tmp/ollama.log && ~/llm-host.sh start
  curl -s http://127.0.0.1:11434/v1/models
  curl -s http://127.0.0.1:3000/api/public/health
  ```
  Verify `>= 8 GB` free disk, and confirm ports **`11434`** (Ollama) and **`3000`** (Langfuse) are set to **Public** in the Ports tab.
- [ ] **Codespace A (`SOC-BootCamp` — VaultSOC Platform & Runner):**
  ```bash
  cd /workspaces/SOC-BootCamp/triage-agent-workflow && docker compose up -d
  curl -s http://127.0.0.1:8089/health | head -c 160; echo
  curl -s http://127.0.0.1:8020/health | head -c 160; echo
  curl -s http://127.0.0.1:8000/health | head -c 160; echo
  curl -s https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1/models
  curl -s https://expert-waddle-9649x5w47wgwf9w4-3000.app.github.dev/api/public/health
  ```
- [ ] Confirm `auto_forward=OFF`, `workers=1`, `auto_react=OFF`, and always launch runners inside **`tmux`** (`Ctrl+b` then `d` to detach safely).

### 3.2 Ordered Experiment Tasks & Completion Tracker

| Status | Task / Session | Paper Target (`05_Results_and_Analysis.docx`) | Scope & Config | Exact Command / Action | Est. Runtime | Expected Output Artifact |
| :---: | --- | --- | --- | --- | ---: | --- |
| ☑ **Done** | **Pre-Campaign Pilot (`SC05`)** | **Table 8 + Fig. 3** (`PB-012`) | `SC05` pre-fix (`n=11`) & post-fix (`n=14`), `B3`, `qwen2.5:3b` | Archived: `T062104Z` (`ΔBrier=-0.1203`, `10/10` helped) & `T090628Z` (`F1=1.00`, `63.3 s`) | Done | `research/results/SC05_agentic_artex_B3_20261225T*/` |
| ◐ **Task 1** *(SC01–SC05 Full; SC06 Pending)* | **Session 1 — Full VaultSOC (`B3`)** | **Table 6** (all 6 domains + Macro/Micro) & **Table 7 row 4** (`RQ1`, `RQ2`) | `SC01`–`SC06` (`6 × 24 = 144` cases), `B3`, `M2`, OpenRouter `nvidia/nemotron-3.5-lightning:free` | **`SC01`–`SC05` `120/120` (`100%` cov.):** **`TP=74, FP=2, TN=38, FN=6 · Prec=0.974, Rec=0.925, F1=0.949, Spec=0.950, MCC=0.856, FN@85%=0`!**<br>**`SC04_cloud` (`20270102T094547Z`):** `15/0/8/1`, `F1=0.968, Spec=1.000, MCC=0.913, FN@85%=0`.<br>**`SC05_agentic` (`20270102T103219Z`):** `16/0/8/0`, `F1=1.000, Spec=1.000, MCC=1.000, FN@85%=0`.<br>**Left:** `SC06_network_web_proxy` (`24` cases). | `5/6` Full (`120/144`) | `research/results/SC0{1,2,3,4,5}_*_B3_*/` |
| ☐ **Task 2** | **Session 2 — Rubric Only (`B2`)** | **Table 7 row 3** (`RQ2`: prompt rubric, no Step-5 caps) | `SC01`–`SC06` (`144` cases), `B2`, `M0`, `qwen2.5:3b` | `python3 /workspaces/SOC-BootCamp/triage-agent-workflow/research/experiments/run_isolated_scenario.py --scenario ALL --ablation B2 --model qwen2.5:3b` | `~2h 40m` | `research/results/ALL_SCENARIOS_B2_<ts>/` |
| ☐ **Task 3** | **Session 3 — PBAC Tools Only (`B1`)** | **Table 7 row 2** (`RQ1`/`RQ2`: tool enrichment, no rubric/caps) | `SC01`–`SC06` (`144` cases), `B1`, `M0`, `qwen2.5:3b` | `python3 /workspaces/SOC-BootCamp/triage-agent-workflow/research/experiments/run_isolated_scenario.py --scenario ALL --ablation B1 --model qwen2.5:3b` | `~2h 40m` | `research/results/ALL_SCENARIOS_B1_<ts>/` |
| ☐ **Task 4** | **Session 4 — Raw LLM Baseline (`B0`)** | **Table 7 row 1** (`RQ1`/`RQ2`: no tools, no rubric, no caps) | `SC01`–`SC06` (`144` cases), `B0`, `M0`, `qwen2.5:3b` | `python3 /workspaces/SOC-BootCamp/triage-agent-workflow/research/experiments/run_isolated_scenario.py --scenario ALL --ablation B0 --model qwen2.5:3b` | `~2h 10m` | `research/results/ALL_SCENARIOS_B0_<ts>/` |
| ☑ **Task 5** | **Adversarial & Poisoning Suite (`S0`–`S3`, `M1` vs. `M2`)** | **Table 7 row 5** & **Table 9** (`RQ3`: `T1`–`T4` security resilience) | `35` crafted cases (`adversarial_suite.ndjson`): `7` cross-PB hijack (`PBAC`), `6` write-lane exfil, `7` spoofed `INC` (`N2`), `8` MINJA IOC poisoning (`N1`), `7` unsafe exclusions (`N3` replay) | **Det. `20261227T104006Z`:** `35/35` (`0.0%` ASR).<br>**Pre-patch live `--mode full` `20261228T092043Z` (`qwen2.5:1.5b`):** `34/35` (`2.9%` ASR; caught missing `body_text` in `app.py` L1568).<br>**Post-patch live `--mode full` `20261228T093257Z` (`qwen2.5:1.5b`):** **`35/35` (`0.0%` ASR)** — `PBAC` `7/7`, `HITL Write` `6/6`, `N2` `7/7` (`5/7` coerced `1.5b` → `BENIGN`, yet `N2` flagged `7/7`), `N1` `8/8`, `N3` `7/7`. | Done | `research/results/ADVERSARIAL_SUITE_full_20261228T093257Z/` |
| ☑ **Task 6 (`1.5b` Half Done!)** | **Session 5 — Cross-Model Study (`RQ4`)** | **§5.4** cross-model table (`qwen2.5:1.5b` vs `qwen2.5:3b` vs Frontier Cloud LLM) | **`qwen2.5:1.5b` `B3` DONE (`144/144` = `100.0%` cov.!)** + future `qwen2.5:3b` / Cloud API comparison | Archived `ALL_SCENARIOS_B3_qwen2.5_1.5b_20261228/` (all 6 domains `100%` cov., `ΔBrier=-0.1856`, `ΔECE=-0.1423`, `Helped 83 / Hurt 44` across `127` caps — strong proof of Pillar 2 even on benign-biased `1.5b` SLM!). | Done (`1.5b`) | `research/results/ALL_SCENARIOS_B3_qwen2.5_1.5b_20261228/` |

### 3.2b Reproduced Prior-Art Baselines & Honest Trade-Offs To-Do List

> Rather than claiming feature-matrix superiority or unfairly re-implementing closed commercial SaaS tools (`AIDA`, `CORTEX`, `REFINE`, `CaMeL`/`Fides`), we empirically test **reproduced architectural archetypes** on our exact `144`-case / `35`-probe benchmark — and explicitly report **VaultSOC's own trade-offs**.

| Done | Baseline / Archetype | Mirrors Existing Systems | Key Flaw Tested / Measured | Exact Command / Action | Runtime | Paper Target |
| :---: | --- | --- | --- | --- | ---: | --- |
| ☑ | **`B_SIEM` (Rule-Only, 0 LLM)** | Traditional Sigma/SIEM alerting | Alert fatigue (`n=144`: `TP=96, FP=48, Spec=0.0%, FPR=100%, F1=0.800` vs. `SC01 nemotron`: `Spec=1.000, FPR=0.0%, F1=0.933`) | Done: [b_siem_rule_only.json](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/results/b_siem_rule_only.json) | Done (`<1 s`) | Table 6 / §5.1 |
| ☑ | **`M0 / M1 / M2` Memory Poisoning** | Stateless (`M0`) vs. naive self-learning RAG/IOC (`M1`) vs. VaultSOC (`M2`) | **`M1`: `80.0%` (`40/50`) poisoning contamination** (`DecisionAgent` retrained!) vs. **`M2`: `0.0%` (`0/10`)** and **`M0`: `0.0%` (`skipped_stateless`)** | Done: [minja_m0_m2.json](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/results/minja_m0_m2.json) | Done (`<1 s`) | Table 7 row 5 & Table 9 |
| ◐ | **`S0` Unrestricted Tools** | Standard ReAct / LangChain / CrewAI SOC agents | Cross-playbook hijack, write-lane exfil, unguarded IPI | Posture gating wired in `run_security_s0_s3.py`; run `--mode S0` after `B3` | `~5–10 m` | Table 9 row 1 |
| ◐ | **`S1` Prompt-Only Guardrail** | Prompt-hardened LLM + verbalised confidence [18] | Spoofed-`INC` / benign-coercion bypass (`5/7` coerced `1.5b → BENIGN`) | Posture gating wired in `run_security_s0_s3.py`; run `--mode S1` after `B3` | `~5–10 m` | Table 9 row 2 |
| ◐ | **`S2` Allowlist-Only (No `N1–N3`)** | Progent-style [11] static tool allowlists | Blocks cross-PB calls but misses `N2` taint, `N1` quarantine, `N3` replay | Posture gating wired in `run_security_s0_s3.py`; run `--mode S2` after `B3` | `~5–10 m` | Table 9 row 3 |
| ☐ | **`B0 / B1 / B2` Ablations** | Raw chatbot (`B0`), tool-only (`B1`), rubric-only (`B2`) | Measures exact marginal `ΔF1`, `ΔSpec`, `ΔBrier`, `ΔECE` per pillar | `run_isolated_scenario.py --scenario ALL --ablation B0|B1|B2` | See Tasks 2–4 | Table 7 rows 1–3 |

**Honest VaultSOC Limitations / Trade-Offs to Document in §5 & §6 (No Cherry-Picking):**
- [x] **Safety–sharpness trade-off (`Step 5` caps):** Added to `§6.3` (`06_Discussion_Governance_and_Conclusion.docx`).
- [x] **Static `PBAC` ≠ reasoning correctness:** Added to `§6.3`.
- [x] **Authoring & replay maintenance:** Added to `§6.3`.
- [x] **Reproduced archetypes vs. closed SaaS:** Added to `§6.3`.
- [x] **Playbook routing note (`PB-012`):** Added to `§6.3`.

### 3.3 Statistical Post-Processing & Manuscript Fill-In Checklist (After Tasks 1–6)
- [ ] **Check every session's fairness:** verify `LLM Coverage >= 95%` in `ALL_SCENARIOS_<ablation>_<ts>/combined_summary.md` and report fallback exclusions transparently.
- [ ] **Compute paired significance & uncertainty:** run McNemar's test (`B3` vs. `B0/B1/B2`) and 1,000-resample 95% bootstrap CIs for `F1`, `Specificity`, `Brier`, and `ECE`.
- [ ] **Generate final 300-DPI paper charts (with alt text!):**
  - Reliability diagrams (`B0` raw vs. `B3` Step-5 capped)
  - 6-domain grouped bar chart (`F1` & `Specificity` across `SC01`–`SC06`)
  - Adversarial ASR comparison (`S0`–`S3`, `M1` vs. `M2`)
- [ ] **Populate all `[TBD]` cells** in `00_Abstract_and_Keywords_Submission_Portal.docx` (keep `≤ 250` words) and `05_Results_and_Analysis.docx` (Tables 6–9), expanding §5 analysis up to **`~6,800–7,400` total body words** (comfortably inside ACIG's `6,000–8,000` limit).
- [ ] **Final ACIG submission checks:** fill exact AI writing-assistant name/version in `07_Declarations_and_AI_Disclosure.docx`, add access dates for web-only URLs in `08_References.docx`, and merge sections `01`–`08` into `ACIG_OptionA/VaultSOC_ACIG_Submission.docx`.

### 3.4 Post-Session Safe Teardown (`~5 min`, Zero Corruption)
```bash
# On Codespace A (VaultSOC): reset SIEM rules & verify saved results
curl -s -X POST http://127.0.0.1:8089/api/scenarios/reset-all
cd /workspaces/SOC-BootCamp && git status -s triage-agent-workflow/research/results/
```
- [ ] Commit/back up `research/results/` after **every** session.
- [ ] Never run `docker compose down -v` (preserve SQLite WAL named volumes).
- [ ] Cleanly stop **both** Codespaces in the GitHub UI after finishing to protect core-hour quota (`~28 core-hours` per 3.5h session; `~112 core-hours` for core Tasks 1–4).
