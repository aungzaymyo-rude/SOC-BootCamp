# VaultSOC Manuscript Blueprint & Section-by-Section `.docx` Writing Plan

**Working Title:** *VaultSOC: A Playbook-Gated, Evidence-Capped Architecture for Secure Autonomous SOC Alert Triage*  
**Target Venues:** **ACSAC 2027** / **Computers & Security (Elsevier)** *(Workshop/Short Track: **AISec 2027** / **ACM DTRAP**)*  
**Core Citations Source:** [references.bib](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/references.bib) (`62` verified entries) & [LITERATURE_REVIEW_REPORT.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/LITERATURE_REVIEW_REPORT.md) (`60` included papers)

---

## 1. Dedicated Folder Structure

```text
/workspaces/SOC-BootCamp/Manuscript/
├── MANUSCRIPT_PLAN.md                       # Master blueprint & writing tracker (this file)
├── sections/                                # Modular section-by-section .docx drafts
│   ├── 01_Title_Abstract_Introduction.docx
│   ├── 02_Related_Work.docx
│   ├── 03_Threat_Model_and_Architecture.docx
│   ├── 04_Playbooks_Calibration_and_Decision_Agent.docx
│   ├── 05_Experimental_Setup_and_Datasets.docx
│   ├── 06_Local_SLM_Inference_Optimization.docx
│   ├── 07_Results_and_Evaluation.docx
│   ├── 08_Discussion_Threats_and_Conclusion.docx
│   └── 09_References.docx
├── figures/                                 # Publication-ready PNG/SVG diagrams & charts
└── merged/                                  # Auto-merged camera-ready manuscript (.docx)
    └── VaultSOC_Full_Manuscript.docx
```

---

## 2. Exact `.docx` Section Breakdown & Pre-Experiment Readiness

| # | Exact `.docx` File | Target Length | Key Subsections, Tables & Figures | Source Grounding | Status |
| --- | --- | ---: | --- | --- | --- |
| **01** | `sections/01_Title_Abstract_Introduction.docx` | `~1.5–2 pages` | Title, Author Block, Structured Abstract *(numeric placeholders for final metrics)*, Keywords, ACM CCS; **§1 Introduction**: SOC alert fatigue + trust gap in agentic SOCs, 4 concrete failure modes (unscoped tools, overconfident verbalized scores, memory poisoning, unverified rule tuning), Core Thesis, **Summary of Contributions (`G1`–`G7` / `N1`–`N10`)**, Paper Organization | `RESEARCH_PLAN.md` §1–§2 | **Ready to write now** |
| **02** | `sections/02_Related_Work.docx` | `~2–2.5 pages` | **§2.1** LLM & Multi-Agent SOC Triage (AIDA, CORTEX, REFINE, ALERT-BENCH); **§2.2** Deterministic Agent Access Control & Sandboxing (CaMeL, Fides, Progent, IsolateGPT, MCP-Secure); **§2.3** LLM Confidence Calibration & Selective Prediction (Xiong et al., Transcend, Bayesian SOC); **§2.4** Agent Memory Poisoning & Feedback Loops (AgentPoison, PoisonedRAG, MINJA); **§2.5** LLM Detection Engineering & Rule Tuning (RulePilot, Sigma); **Table 1: Gap Comparison Matrix** (VaultSOC vs. prior art across 7 axes) | `LITERATURE_REVIEW_REPORT.md` (`60` papers), `references.bib` | **Ready to write now** |
| **03** | `sections/03_Threat_Model_and_Architecture.docx` | `~2.5–3 pages` | **§3.1** Threat Model (4 adversary classes: untrusted telemetry, static/adaptive indirect prompt injection, MINJA query-only IOC poisoning, spoofed `INC` trust signals; TCB definition); **§3.2** Four-Trust-Zone Architecture (**Figure 1: System Architecture**); **§3.3** Zero-Credential Agent & Playbook-Based Access Control (PBAC) Tool Vault Gateway (`read` / `intel_write` / HITL-`write` lanes, `27` PBAC-enforced tools); **§3.4** 4-Tier Trust-Aware Memory (`N10`: Working / Episodic / Semantic / Read-Only Procedural) & `PROVISIONAL → VERIFIED` IOC Gate (`N1`); **§3.5** Telemetry-Backed Enterprise Digital Twin (CMDB, IdP, ITSM `CHG`, Signed Allowlist, Stateful Containment) | `RESEARCH_PLAN.md` §3, `tool-gateway/app.py`, `digital_twin.py`, `memory_store.py` | **Ready to write now** |
| **04** | `sections/04_Playbooks_Calibration_and_Decision_Agent.docx` | `~2.5–3 pages` | **§4.1** 12 Bounded Domain Playbooks (`PB-001`–`PB-012`, incl. `PB-011` Cloud/Bedrock LLMjacking & `PB-012` Autonomous Agentic/ARTEX Machine-Speed Intrusion Triage + Tempo Analysis) (**Table 2: Playbook-to-Tool PBAC Matrix**); **§4.2** Two-Layer Event Correlation (Stage 2.1 SIEM/Playbook Context + `N6` Cross-Alert Incident Clustering); **§4.3** Step-5 Deterministic Evidence-Capped Confidence Guardrails (Dual `BENIGN`/`SUSPICIOUS` rubrics, hard caps `69/74/84/89/94/97/99%`, Taint-Aware `INC` Ticket Check `N2`); **§4.4** Step-5.5 Self-Learning Decision Agent (`N9`: independent calibrated scores for `VERDICT_CLOSE`, `TUNE_RULE`, `ESCALATE_IR`, `REQUEST_INFO` learned safely from HITL overrides); **§4.5** HITL-Gated SIEM Rule Tuning with Shadow Replay (`N3`) & Closed-Loop SIEM Write-Back (**Figure 2: End-to-End Triage & Calibration Pipeline**) | `triage-agent-workflow/app.py`, `decision_agent.py`, `RESEARCH_PLAN.md` | **Ready to write now** |
| **05** | `sections/05_Experimental_Setup_and_Datasets.docx` | `~2–2.5 pages` | **§5.1** Research Questions (`RQ1`–`RQ5`); **§5.2** Detection Rule Corpus & 6-Domain Stratification (`2,241` global rules → `1,145` zero-overlap isolated rules across `SC01`–`SC06`, reducing Windows skew `89.7:1 → 5.0:1`) (**Table 3: Isolated Scenario Rule & Dataset Matrix**); **§5.3** Balanced Case Construction (`30` events/scenario = `16` TP + `8` Alert-Firing Benign-FP backed by Digital Twin `CHG`/email auth + `6` Silent Baselines → `144` balanced cases, `2:1` TP:FP; plus `80`-email expanded corpus); **§5.4** Ablation Conditions (`B0` Raw LLM, `B1` Playbook-Only, `B2` Playbooks+PBAC, `B3` Full VaultSOC) & Zero-Leakage Protocol (`_LLM_STRIP_GT_KEYS`, `engine=llm_only` fair metric, auto-react LLM gate); **§5.5** Evaluation Metrics (TP/FP/TN/FN, Precision, Recall, F1, Specificity, FPR, MCC, Macro-F1, Raw vs. Step-5 Brier & ECE, Auto-Close FNR, Latency, Tokens) & Dual-Codespace Observability Stack (Langfuse + Netdata) | `DATASET_AND_RULE_BALANCE_REPORT.md`, `EXPERIMENT_SCENARIOS.md`, `SESSION_EXECUTION_PLAN.md`, `datasets/scenarios/manifest.json` | **Ready to write now** |
| **06** | `sections/06_Local_SLM_Inference_Optimization.docx` | `~1.5 pages` | **§6.1** Motivation: Privacy-Preserving CPU-Only Local SLM Triage (`4-vCPU / 16 GB RAM` commodity deployment); **§6.2** Four Systems Optimizations: (1) Immutable System-Prompt KV-Cache Prefix Reuse (`325` cached tokens), (2) Telemetry Deduplication & Local Payload Compaction, (3) Streaming SSE + Output Budgeting (`max_tokens=420`, avoiding `json_object` CPU grammar deadlocks), (4) Single-Worker Queue Pacing & Native `ggml` Runner Tuning (**Table 4: Measured Latency & Token Reduction Before/After** — *already measured!*) | `Inference Optimization/README.md` & `01`–`04` | **Ready to write now** |
| **07** | `sections/07_Results_and_Evaluation.docx` | `~3–3.5 pages` | **Structured Template + Live Pilot Numbers Ready for Final Fill-In:** **§7.1** Main 6-Domain `B3` Results (**Table 5: Per-Domain `SC01`–`SC06` Metrics**); **§7.2** Ablation Study `B0` vs `B1` vs `B2` vs `B3` (**Table 6** + **Figure 3: Calibration Reliability & Brier/ECE Drop**); **§7.3** Autonomous Agentic Attack (`SC05` ARTEX) Deep-Dive *(pilot `F1=1.00, Brier=0.0180` already measured; full `24`-case TP+BFP slot ready)*; **§7.4** Security & Prompt-Injection Resilience (`PBAC` Block Rate, `N1` IOC Poisoning Resistance, `N2` Ticket Spoof Detection); **§7.5** Cross-Model & Efficiency Trade-Offs (`qwen2.5:3b` vs `qwen2.5:1.5b` vs Cloud LLM + Netdata/Langfuse profiles) | `research/results/` (populated as Sessions 1–5 complete) | **Skeleton + tables ready now; numbers filled after Sessions 1–5** |
| **08** | `sections/08_Discussion_Threats_and_Conclusion.docx` | `~1.5 pages` | **§8.1** Key Takeaways (why bounded playbooks + deterministic caps elevate 3B local SLMs); **§8.2** Threats to Validity (Internal: synthetic/curated benign-FP alignment; External: offline Digital Twin vs. live EDR; Construct: single-model bias & CPU latency ceilings); **§8.3** Ethical & Operational Deployment Considerations (HITL accountability, avoiding auto-containment false positives); **§8.4** Conclusion & Future Work (Conformal Prediction Risk Control, live cloud/EDR connectors) | `RESEARCH_PLAN.md` + `DATASET_AND_RULE_BALANCE_REPORT.md` | **Draft now; refine after results** |
| **09** | `sections/09_References.docx` | `~2–3 pages` | Complete formatted academic bibliography (`ACM` / `IEEE` style) generated deterministically from [references.bib](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/references.bib) (`62` verified DOIs / arXiv / USENIX / NDSS / NeurIPS entries — zero fabricated citations) | `research/references.bib` | **Ready to generate now** |

---

## 3. Recommended Writing Order (Before Running Sessions 1–5)

1. **Batch 1 (Foundations):** `01_Title_Abstract_Introduction.docx` + `02_Related_Work.docx` + `09_References.docx`
2. **Batch 2 (System & Methods):** `03_Threat_Model_and_Architecture.docx` + `04_Playbooks_Calibration_and_Decision_Agent.docx`
3. **Batch 3 (Experiments & Engineering):** `05_Experimental_Setup_and_Datasets.docx` + `06_Local_SLM_Inference_Optimization.docx`
4. **Batch 4 (Evaluation Shell & Wrap-up):** `07_Results_and_Evaluation.docx` *(tables pre-formatted with `[TBD — Session 1..5]` slots)* + `08_Discussion_Threats_and_Conclusion.docx`
5. **Post-Experiment Merge:** Fill `07` + Abstract numbers from `ALL_SCENARIOS_*` exports and auto-merge into `merged/VaultSOC_Full_Manuscript.docx`.
