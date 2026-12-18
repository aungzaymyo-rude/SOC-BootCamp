# Literature Review & Novelty Gap Report — VaultSOC

- **Generated on:** 2026-12-18
- **Search Sources:** Scopus (live, institutional access via Khon Kaen University, run in Chrome), Crossref REST API (DOI resolution), arXiv / NeurIPS / USENIX / NDSS / ACL Anthology pages (web search + fetch)
- **Date Range Covered:** 2021–2026 (Scopus `PUBYEAR > 2020/2021/2022` per query; arXiv through Dec 2026)
- **Total Records Retrieved:** 12,154 raw Scopus hits across Q1–Q7 + narrowed variants → ~480 titles screened (top 25–40 per query by *Cited by*) → **60 included** (relevance ≥ 3) + 2 provisional (scope check pending); 44 of the 62 have Crossref-verified DOIs, the other 18 are verified via arXiv / USENIX / NDSS / NeurIPS pages
- **Associated BibTeX:** `research/references.bib` *(move to `research/paper/references.bib` when drafting)*
- **Raw Scopus captures:** `research/notes/scopus_exports/Q1.txt … Q7.txt` (title | first author | source | year | citations, as displayed by Scopus on 2026-12-18)

> **Method caveat (read first).** Scopus results were captured from the results page (top N by citation count), not by full CSV/BibTeX export, so the PRISMA counts below are *title-level screening of the top-cited slice*, not a full-population screen. To make this PRISMA-compliant for a journal submission, export the complete result sets for Q1, Q2b, Q3, Q5, Q6 (all ≤ 541 records) and re-screen. Q2, Q4 and Q7 as written in `LITERATURE_SEARCH_PROMPTS.md` were too broad or polluted and were replaced by narrowed variants (Q2b, Q4b, Q7b/Q7c); the exact strings are given in §1.1.

---

## 1. PRISMA-Style Screening Summary

| Query / Source | Raw Hits | Screened (top-N by citations) | Screened Out (Reason) | Included |
|---|---:|---:|---|---:|
| Q1 — LLM SOC Triage | 155 | 40 | Off-topic energy/ODE/federated papers; generic CTI RAG; phishing-site XAI | 10 (+2 provisional) |
| Q2 — Agent Access Control / PBAC (as written) | 8,279 | 40 | Query too broad: `capability*`, `tool*`, `API*` pull in every tool-augmented LLM app (EDA, medicine, power grids) | 0 |
| Q2b — Agent access control (narrowed) | 386 | 40 | Simulation/benchmark-only agents, VR/education, non-security tool use | 9 |
| Q3 — Indirect Prompt Injection | 541 | 35 | Jailbreak-only, LLM-as-judge attacks, smishing, honeypots | 10 |
| Q4 — Confidence Calibration (as written) | 1,120 | 30 | Dominated by medical/robotics/geoscience UQ | 2 |
| Q4b — Calibration × security (narrowed) | 352 | 30 | Soil carbon, batteries, power systems (conformal/UQ in other fields) | 3 |
| Q5 — Memory Poisoning / IOC DB | 138 | 30 | Recommender-system RAG poisoning, OSINT surveys, blockchain CTI sharing | 4 |
| Q6 — HITL SIEM Rule Tuning | 64 | 30 | Fuzzy control, microservice remediation, recommender "SIGMA" name collisions | 4 |
| Q7 — SOC Benchmarks (as written) | 438 | 30 | `"BOTS"` matches chatbots; medical/education LLM evals | 0 |
| Q7b — ATT&CK / OTRF / APT29 datasets (narrowed) | 576 | 30 | IoT/IIoT IDS datasets (Edge-IIoTset, CICIoV) | 2 |
| Q7c — LLM benchmark × SOC tasks | 105 | 25 | Microservice RCA, CI/CD logs, generic log parsing | 4 |
| Web / arXiv / Snowballing | — | ~45 | Vendor marketing, non-archival blogs | 12 |
| **Total** | **12,154** | **~480** | — | **60 (+2 provisional)**; each paper counted once, under the first query that returned it |

### 1.1 Exact narrowed query strings used (Scopus Advanced Search)
```text
Q2b: TITLE-ABS-KEY(("LLM agent*" OR "AI agent*" OR "LLM-based agent*" OR "language model agent*" OR "agentic" OR "tool-calling" OR "tool use") AND ("access control" OR "least privilege" OR "privilege separation" OR "policy enforcement" OR "sandbox*" OR "information flow control" OR "privilege control")) AND PUBYEAR > 2021 AND DOCTYPE(ar OR cp) AND LANGUAGE(english)

Q4b: TITLE-ABS-KEY(("confidence calibration" OR "calibration error" OR "calibrated confidence" OR "conformal prediction" OR "uncertainty quantification" OR "selective classification" OR "abstention" OR "reject option") AND ("intrusion detection" OR "alert triage" OR "security operation*" OR "SOC" OR "malware" OR "phishing" OR "cybersecurity" OR "threat detection")) AND PUBYEAR > 2020 AND DOCTYPE(ar OR cp) AND LANGUAGE(english)

Q7b: (TITLE-ABS-KEY("APT29" OR "OTRF" OR "Mordor" OR "Security-Datasets" OR "Boss of the SOC" OR "ATT&CK Evaluation*") OR TITLE-ABS-KEY(("MITRE ATT&CK" OR "security operation*" OR "SOC" OR "cyber threat intelligence") AND ("benchmark*") AND ("LLM*" OR "large language model*"))) AND PUBYEAR > 2020 AND DOCTYPE(ar OR cp) AND LANGUAGE(english)

Q7c: TITLE-ABS-KEY(("LLM*" OR "large language model*" OR "AI agent*") AND ("benchmark*") AND ("security operation*" OR "SOC analyst*" OR "threat hunting" OR "incident response" OR "alert triage" OR "log analysis" OR "Sysmon")) AND PUBYEAR > 2022 AND DOCTYPE(ar OR cp) AND LANGUAGE(english)
```

**Recommendation:** replace Q2, Q4 and Q7 in `LITERATURE_SEARCH_PROMPTS.md` with Q2b, Q4b and Q7c.

---

## 2. Executive Key Findings & Primary Research Area

- **Recommended Primary Area:** Security Systems & Architecture — *least-privilege, deterministically-gated LLM agents applied to SOC alert triage* (systems paper with an applied-SOC evaluation), not "LLM for SOC" in general.
- **Recommended ACM CCS 2012 concepts / keywords:** `Security and privacy → Intrusion/anomaly detection and malware mitigation`, `Security and privacy → Access control`, `Computing methodologies → Natural language processing`; free keywords: *LLM agents, SOC alert triage, least privilege, prompt injection, confidence calibration, human-in-the-loop, memory poisoning*.
- **3-Sentence State of the Art:** LLM-based SOC triage moved in 2025–2026 from single-model prompting to tool-using multi-agent investigators with evidence ledgers (CORTEX, AIDA on ALERT-BENCH, REFINE), but those systems treat the agent's tool access, its confidence and its learned knowledge as trusted. In parallel, the agent-security community built deterministic defenses — capability/IFC planners (CaMeL, Fides), programmable privilege policies (Progent), execution isolation (IsolateGPT) and MCP access-control layers — evaluated almost entirely on generic office-style tasks (AgentDojo). Calibration and memory-poisoning research exists in both general LLM and classic IDS settings, but no SOC-triage system yet combines code-enforced confidence caps, poisoning-resistant IOC memory and HITL-gated rule tuning.
- **Strongest Novelty Claim (checked against what was found):** *VaultSOC is the first SOC-triage architecture in which (i) the agent holds no credentials and every tool call is authorized per active playbook by an external gateway, (ii) the reported confidence is upper-bounded in code by evidence completeness and audited by ECE against analyst verdicts, and (iii) both feedback loops (IOC store and detection rules) are write-gated against the agent.* None of the 60 included papers combines even two of these three in a SOC setting.
- **Biggest Overlap / Risk to Address Early:** Reviewers from the agent-security community will say PBAC is a *static special case of Progent policies or CaMeL capabilities*, and reviewers from the SOC community will point to **iThelma** (an LLM threat-hunting agent explicitly "playbook-driven", IEEE CNS 2025) and to **CORTEX / AIDA / REFINE** as recent multi-agent triage baselines. Read iThelma in full before claiming "playbook-gated" as new, and position PBAC as *domain-specific policy instantiation + evaluation under SOC-telemetry injection*, not as a new access-control primitive.

---

## 3. Master Related-Work Comparison Matrix

Legend: `Yes` = fully addressed · `Partial` = limited/prompt-only · `No` = not addressed (verified from abstract/full text) · `?` = not verified (only title/abstract seen; read before citing a cell) · `N/A` = out of scope

| Paper / System (`citekey`) | Year | Venue | PBAC / Scoped Tools | Secret Isolation | Prompt-Inj. Defense | Calibrated Conf. (Caps / ECE) | IOC / Memory Loop | Anti-Poisoning | HITL Rule Tuning | Dry-Run Tuning | Dataset / Scale | Small/Free LLM Tested |
|---|---:|---|---|---|---|---|---|---|---|---|---|---|
| **VaultSOC (Ours)** | 2026 | Target | **Yes** | **Yes** | **Yes (PBAC; taint N2 planned)** | **Yes (Caps + ECE)** | **Yes (TTL)** | **Planned (N1)** | **Yes (10 rules)** | **Planned (N3)** | 941,181 events (ATT&CK Evals APT29/APT3, OTRF, Zeek, Log4Shell) | **Yes** |
| AIDA / ALERT-BENCH `tsegai2026aida`, `tsegai2026alertbench` | 2026 | arXiv | No (fixed SIEM interface; only Executor touches SIEM) | No | No | Partial (agents emit confidence; not used as threshold) | No (per-alert ledger only) | No | No | No | AIT-LDSv2 via Wazuh; 1,247–1,664 alerts | Partial (Claude Haiku 5.5 among models) |
| CORTEX `wei2025cortex` | 2025 | NeurIPS 2025 (track Unverified) / arXiv | ? | ? | No (cites OWASP only) | ? | ? | ? | No | No | Production SOC investigations from 10+ scenarios | ? |
| REFINE `chen2026refine` | 2026 | arXiv | ? | ? | No (adversarial out of scope) | No (binary decisions) | Partial (skill evolved from analyst dispositions) | No (assumes clean labels) | Partial (evolves NL judgment rules) | No | Industrial SOC, 4 scenarios, 100+150 alerts each | Yes (DeepSeek-V3.2, Kimi-K2.6) |
| iThelma `chen2025ithelma` | 2025 | IEEE CNS | ? (playbook-driven) | ? | ? | ? | ? | ? | ? | ? | ? | ? |
| Adaptive AI SOC Agent `chichurov2026adaptive` | 2026 | ICAIC | ? ("beyond linear playbooks") | ? | ? | ? | ? | ? | ? | ? | ? | ? |
| AgentSOC `roy2026agentsoc` | 2026 | ICAIC | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? |
| CaMeL `debenedetti2026camel` | 2026 | IEEE SaTML | Yes (capabilities) | Partial | Yes (by design) | N/A | N/A | N/A | N/A | N/A | AgentDojo | ? |
| Fides `costa2025fides` | 2025 | arXiv (listed NeurIPS 2026) | Yes (IFC labels + policies) | Yes (confidentiality labels) | Yes (deterministic) | N/A | N/A | N/A | N/A | N/A | AgentDojo | ? |
| Progent `shi2025progent` | 2025 | arXiv | Yes (DSL policies, LLM-generated) | ? | Yes | N/A | N/A | N/A | N/A | N/A | AgentDojo-style | ? |
| IsolateGPT `wu2025isolategpt` | 2025 | NDSS | Partial (hub-and-spoke app isolation) | Partial | Partial | N/A | N/A | N/A | N/A | N/A | Attack case studies | ? |
| MCP-Secure `singh2026mcpsecure` | 2026 | IEEE OJ-CS | Yes (runtime access-control layer) | ? | ? | N/A | N/A | N/A | N/A | N/A | ? | ? |
| Data access permissions `wu2026datapermissions` | 2026 | IEEE S&P | Partial (automated permissions) | ? | ? | N/A | N/A | N/A | N/A | N/A | ? | ? |
| Bayesian DL for SOC `yang2024bayesiansoc` | 2024 | Computers & Security | N/A | N/A | N/A | Partial (UQ for anomaly detection, not LLM) | N/A | N/A | N/A | N/A | ? | N/A |
| AgentPoison `chen2024agentpoison` | 2024 | NeurIPS | N/A | N/A | N/A | N/A | Attack on memory/RAG | No (attack paper) | N/A | N/A | 3 agents | ? |
| RulePilot `wang2026rulepilot` | 2026 | ICSE | ? | ? | ? | ? | N/A | ? | Partial (rule *generation*) | ? | ? | ? |

---

## 4. Thematic Breakdown of Included Papers

> Citation counts are Scopus "Cited by" on 2026-12-18. Method summaries for papers marked † come from abstracts/full text read in this session; others are title-level only and must be read before being described in the paper.

### 4.1 Theme 1 — LLM & Agentic SOC Alert Triage
- **`tsegai2026aida` — From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage** (Tsegai, Kantchelian, Yao, Gao; 2026; arXiv) — [arXiv:2610.10608](https://arxiv.org/abs/2610.10608) †
  - *Method:* Compares five reasoning strategies for tier-1 triage, then proposes AIDA, a multi-agent design with a committed thesis, independent Adversary, separate Judge and append-only ledger.
  - *Dataset & Metrics:* ALERT-BENCH (AIT-LDSv2 replayed through Wazuh), 1,247 alerts; F1, false-negative rate. Every baseline strategy missed ≥40.4% of attack alerts; AIDA reports F1 0.958 and 3.1% FNR.
  - *Limitations / Gap vs. VaultSOC:* No access control, no injection defense or tests, confidence not used as a threshold, no persistent memory, no rule tuning. **Use as primary triage-quality baseline.**
- **`tsegai2026alertbench` — Benchmarking LLM Agents for SOC Alert Triage: Performance and Failure Modes** (Tsegai, Gao; 2026; arXiv) — [arXiv:2612.08243](https://arxiv.org/abs/2612.08243) †
  - *Method/Data:* Interactive benchmark: agent starts from one detector alert, queries replayed SIEM telemetry through a fixed tool interface, returns dismiss/escalate; 24,960 investigations over 1,664 alerts; GPT-4.1, GPT-5.4, Claude Haiku 5.5.
  - *Findings:* No configuration wins across models/scenarios; more compute does not help; empty query results drive wrong dismissals; self-revision tends to overturn correct answers.
  - *Gap:* No access control, calibration or injection. **Adopt ALERT-BENCH as an external benchmark** — it directly answers the "only ATT&CK Evals" dataset criticism.
- **`wei2025cortex` — CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage** (Wei, Tay, Liu, Pan, Luo, Zhu, Jordan; 2025; listed on neurips.cc 2025 — main vs. workshop track Unverified) — [arXiv:2510.00311](https://arxiv.org/abs/2510.00311) †
  - *Method:* Role-specialized agents (behavior analysis, evidence acquisition querying SIEM/TI, reasoning) with auditable decisions; releases fine-grained production SOC investigation traces.
  - *Gap:* Security of the agent itself not addressed beyond mentioning OWASP; tool access unscoped.
- **`chen2026refine` — REFINE: A Resilient Evolution Framework for Intelligent Enterprise Alert Triage in SOCs** (Chen, Long, Wang; 2026; arXiv) — [arXiv:2609.32516](https://arxiv.org/abs/2609.32516) †
  - *Method:* Encodes analyst expertise as an evolving agent "skill" updated from real analyst dispositions; recall = 1.0 treated as a hard constraint, accuracy measures benign auto-close.
  - *Gap:* Closest to VaultSOC's feedback loop, but explicitly assumes no adversarial manipulation of the evolution data — exactly the anti-poisoning gap (G3). Binary outputs, no calibration.
- **`singh2025llmsoc` — LLMs in the SOC: An Empirical Study of Human-AI Collaboration in Security Operations Centres** (Singh, Tariq, Jalalvand, Baruwal Chhetri, Nepal, Paris, Lochner; 2025; arXiv, under review) — [arXiv:2508.18947](https://arxiv.org/abs/2508.18947) †
  - 3,090 queries from 45 analysts over 10 months at eSentire; analysts used the LLM as a sensemaking aid and kept decision authority. **Motivates HITL-gated writes.**
- **`deason2025cybersoceval` — CyberSOCEval: Benchmarking LLMs Capabilities for Malware Analysis and Threat Intelligence Reasoning** (Deason et al., Meta & CrowdStrike; 2025; arXiv) — [arXiv:2509.20166](https://arxiv.org/abs/2509.20166) † — Multiple-choice benchmark (malware sandbox reports, TI reports); not interactive triage.
- **`rieger2026alertllm` — Possibilities and limitations of using LLMs for alert classification and prioritization** (Rieger, Shah, Alam et al.; 2026; Expert Systems with Applications) — [10.1016/j.eswa.2026.133194](https://doi.org/10.1016/j.eswa.2026.133194)
- **`srinivas2025aisoc` — AI-Augmented SOC: A Survey of LLMs and Agents for Security Automation** (Srinivas et al.; 2025; J. Cybersecurity and Privacy; 52 cites) — [10.3390/jcp5040095](https://doi.org/10.3390/jcp5040095)
- **`habibzadeh2026llmsoc` — LLMs for Security Operations Centers: A Comprehensive Survey** (Habibzadeh, Feyzi, Atani; 2026; J. Electrical and Computer Engineering) — [10.1155/jece/3383674](https://doi.org/10.1155/jece/3383674)
- **`ismail2025soar` — Toward Robust SOAR in SOCs with a Hyper-Automation Approach Using Agentic AI** (Ismail et al.; 2025; Information; 56 cites — most-cited Q1 hit) — [10.3390/info16050365](https://doi.org/10.3390/info16050365)
- **`blefari2026cyberrag` — CyberRAG: An agentic RAG cyber attack classification and reporting tool** (Blefari et al.; 2026; FGCS) — [10.1016/j.future.2025.108186](https://doi.org/10.1016/j.future.2025.108186)
- **`roy2026agentsoc` — AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations Automation** (Roy, Singh; 2026; IEEE ICAIC) — [10.1109/icaic67076.2026.11395783](https://doi.org/10.1109/icaic67076.2026.11395783)
- **`chichurov2026adaptive` — The Adaptive AI SOC Agent – Moving Beyond Linear Playbooks with Cognitive Reasoning** (Chichurov, Ibragimova, Tararykov; 2026; IEEE ICAIC) — [10.1109/icaic67076.2026.11395880](https://doi.org/10.1109/icaic67076.2026.11395880) — *argues against fixed playbooks; useful foil for VaultSOC's opposite stance (playbooks as security boundary).*
- **`mohsin2026humanai` — A Unified Framework for Human–AI Collaboration in SOCs with Trusted Autonomy** (Mohsin, Janicke, Ibrahim et al.; 2026; ACM TOIT) — [10.1145/3837073](https://doi.org/10.1145/3837073)
- **`torstensson2026riskdriven` — Risk-Driven Deployment and Forensic Readiness Framework for AI-Enabled SOCs** (2026; JCP) — [10.3390/jcp6050149](https://doi.org/10.3390/jcp6050149)
- **`akre2025alertfatigue` — From Alert Fatigue to Augmented Defense: A Case for AI Copilots in SOCs** (2025; ITT) — [10.1109/itt69610.2025.11352895](https://doi.org/10.1109/itt69610.2025.11352895)
- **`hmimou2025multiagent` — A Multi-Agent System for Cybersecurity Threat Detection and Correlation Using LLMs** (2025; IEEE Access) — [10.1109/access.2025.3602681](https://doi.org/10.1109/access.2025.3602681)
- **`palma2025loganalysis` — LLMs for Scalable and Explainable Cybersecurity Log Analysis** (2025; JCP) — [10.3390/jcp5030055](https://doi.org/10.3390/jcp5030055)
- **`karlsen2024benchmarking` — Benchmarking LLMs for Log Analysis, Security, and Interpretation** (2024; JNSM; 75 cites) — [10.1007/s10922-024-09831-x](https://doi.org/10.1007/s10922-024-09831-x)
- **`sultana2023cyberops` — Towards Evaluation and Understanding of LLMs for Cyber Operation Automation** (2023; IEEE CNS) — [10.1109/cns59707.2023.10288677](https://doi.org/10.1109/cns59707.2023.10288677)
- **Scope warning:** `wang2024incidenttriage` (ISSRE 2024, [10.1109/issre62328.2024.00056](https://doi.org/10.1109/issre62328.2024.00056)) and `yu2025triangle` (ASE 2025, [10.1109/ase63991.2025.00062](https://doi.org/10.1109/ase63991.2025.00062)) matched Q1 on "incident triage", but they appear in software-reliability venues and are likely about cloud-service incident routing, not security alerts. Verify scope before citing them as SOC work.

### 4.2 Theme 2 — Agent Access Control, Sandboxing & Tool-Vault Isolation
- **`shi2025progent` — Progent: Programmable Privilege Control for LLM Agents** (Shi, He, Wang, Wu, Li, Guo, Song; 2025; arXiv) — [arXiv:2504.11703](https://arxiv.org/abs/2504.11703) † — A DSL for fine-grained tool-call allow/forbid policies enforced at runtime, with LLM-generated per-query policies (Progent-LM). **Most likely "lack of novelty" citation against PBAC.** Differentiate: VaultSOC policies are *analyst-authored per playbook*, not LLM-generated (removing the policy-generator as an injection target), are enforced *outside the agent's process with zero credentials*, and distinguish a HITL-only `write` lane.
- **`wu2025isolategpt` — IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems** (Wu, Roesner, Kohno, Zhang, Iqbal; NDSS 2025) — [10.14722/ndss.2025.241131](https://dx.doi.org/10.14722/ndss.2025.241131) † — Hub-and-spoke isolation of third-party apps; under 30% overhead for three-quarters of queries.
- **`singh2026mcpsecure` — MCP-Secure: A Runtime Access Control Layer for Privilege-Aware LLM Agent Tooling** (Singh, Madisetti; 2026; IEEE OJ-CS) — [10.1109/ojcs.2026.3664314](https://doi.org/10.1109/ojcs.2026.3664314) — architecturally closest to the Tool Vault Gateway; read in full.
- **`wang2026mcpruntime` — Runtime Policy Enforcement for MCP-Based LLM Agents** (Wang, Zhu, Li; 2026; Electronics) — [10.3390/electronics15132829](https://doi.org/10.3390/electronics15132829)
- **`wu2026datapermissions` — Towards Automating Data Access Permissions in AI Agents** (Wu, Yang, Roesner et al.; IEEE S&P 2026) — [10.1109/sp63933.2026.00018](https://doi.org/10.1109/sp63933.2026.00018)
- **`doshi2026verifiablysafe` — Towards Verifiably Safe Tool Use for LLM Agents** (Doshi, Hong, Xu et al.; ICSE 2026, track Unverified) — [10.1145/3786582.3786839](https://doi.org/10.1145/3786582.3786839)
- **`odersky2026trackedcaps` — Securing Agents With Tracked Capabilities** (Odersky, Zhao, Xu et al.; 2026; ACM Conf. on AI and Agentic Systems) — [10.1145/3786335.3813127](https://doi.org/10.1145/3786335.3813127)
- **`patelkhana2026ztgateway` — Zero-Trust Gateway Protocol for Multi-Tenant AI Agents** (2026; IEEE AIIoT) — [10.1109/aiiot68874.2026.11569638](https://doi.org/10.1109/aiiot68874.2026.11569638)
- **`chen2025ithelma` — iThelma: An Autonomous LLM Agent for Cyber Threat Hunting via Playbook-Driven Intelligence** (Chen, Lin, Xie et al.; IEEE CNS 2025) — [10.1109/cns66487.2025.11195050](https://doi.org/10.1109/cns66487.2025.11195050) — **highest-priority full-text read** (matched both Q2b and Q6).
- **`ruan2024toolemu` — Identifying the Risks of LM Agents with an LM-Emulated Sandbox (ToolEmu)** (Ruan et al.; ICLR 2024; 139 cites) — [arXiv:2309.15817](https://arxiv.org/abs/2309.15817) †
- **`ferrag2026promptprotocol` — From prompt injections to protocol exploits: Threats in LLM-powered AI agents workflows** (Ferrag, Tihanyi, Hamouda et al.; 2026; ICT Express) — [10.1016/j.icte.2025.12.001](https://doi.org/10.1016/j.icte.2025.12.001) — threat taxonomy incl. MCP.

### 4.3 Theme 3 — Indirect Prompt Injection, Taint Tracking & IFC
- **`debenedetti2026camel` — Defeating Prompt Injections by Design (CaMeL)** (Debenedetti, Shumailov, Fan et al.; IEEE SaTML 2026) — [10.1109/satml68715.2026.00040](https://doi.org/10.1109/satml68715.2026.00040)
- **`costa2025fides` — Securing AI Agents with Information-Flow Control (Fides)** (Costa, Köpf, Kolluri, Paverd, Russinovich, Salem, Tople, Wutschitz, Zanella-Béguelin; 2025; arXiv; listed at neurips.cc 2026) — [arXiv:2505.23643](https://arxiv.org/abs/2505.23643) † — confidentiality/integrity labels with deterministic policy enforcement, evaluated in AgentDojo; now shipped in Microsoft Agent Framework. **Closest prior art to VaultSOC's taint-aware INC-ID check.**
- **`beurerkellner2025patterns` — Design Patterns for Securing LLM Agents against Prompt Injections** (Beurer-Kellner et al., 14 authors; 2025; arXiv) — [arXiv:2506.08837](https://arxiv.org/abs/2506.08837) † — argues that restricting agents to bounded task classes is the realistic route to guarantees; **cite to justify playbook-scoped agents.**
- **`debenedetti2024agentdojo` — AgentDojo** (Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr; NeurIPS 2024 D&B) — [arXiv:2406.13352](https://arxiv.org/abs/2406.13352); proceedings DOI 10.52202/079017-2636 † — 97 tasks, 629 security cases.
- **`greshake2023indirect` — Not What You've Signed Up For: Indirect Prompt Injection** (Greshake, Abdelnabi, Mishra et al.; AISec 2023; 807 cites) — [10.1145/3605764.3623985](https://doi.org/10.1145/3605764.3623985)
- **`liu2024formalizing` — Formalizing and Benchmarking Prompt Injection Attacks and Defenses** (Liu, Jia, Geng, Jia, Gong; USENIX Security 2024, pp. 1831–1847) — [USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/liu-yupei) †
- **`yi2025bipia` — Benchmarking and Defending against Indirect Prompt Injection Attacks on LLMs** (KDD 2025) — [10.1145/3690624.3709179](https://doi.org/10.1145/3690624.3709179)
- **`chen2025secalign` — SecAlign** (CCS 2025) — [10.1145/3719027.3744836](https://doi.org/10.1145/3719027.3744836)
- **`jia2025taskshield` — The Task Shield** (ACL 2025) — [10.18653/v1/2025.acl-long.1435](https://doi.org/10.18653/v1/2025.acl-long.1435)
- **`an2025ipiguard` — IPIGuard: Tool Dependency Graph-Based Defense** (EMNLP 2025) — [10.18653/v1/2025.emnlp-main.53](https://doi.org/10.18653/v1/2025.emnlp-main.53)
- **`liu2025datasentinel` — DataSentinel** (IEEE S&P 2025) — [10.1109/sp61157.2025.00250](https://doi.org/10.1109/sp61157.2025.00250)
- **`zhan2025adaptive` — Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents** (NAACL Findings 2025) — [10.18653/v1/2025.findings-naacl.395](https://doi.org/10.18653/v1/2025.findings-naacl.395) — **reviewers will expect adaptive attacks against VaultSOC's gateway, not just static payloads.**

### 4.4 Theme 4 — Confidence Calibration, ECE & Conformal Prediction
- **`xiong2024uncertainty` — Can LLMs Express Their Uncertainty?** (Xiong et al.; ICLR 2024; 368 cites) — [arXiv:2306.13063](https://arxiv.org/abs/2306.13063) † — verbalized confidence tends to be overconfident; consistency/hybrid methods do better. **Baseline for VaultSOC's caps.**
- **`tian2023calibration` — Just Ask for Calibration** (Tian, Mitchell, Zhou et al.; EMNLP 2023) — [10.18653/v1/2023.emnlp-main.330](https://doi.org/10.18653/v1/2023.emnlp-main.330)
- **`barbero2022transcend` — Transcending TRANSCEND: Revisiting Malware Classification in the Presence of Concept Drift** (Barbero, Pendlebury, Pierazzi et al.; IEEE S&P 2022) — [10.1109/sp46214.2022.9833659](https://doi.org/10.1109/sp46214.2022.9833659) — conformal-evaluation rejection in security ML; **natural non-LLM baseline for "abstain/escalate when unsure".**
- **`yang2024bayesiansoc` — Towards trustworthy cybersecurity operations using Bayesian Deep Learning to improve uncertainty quantification of anomaly detection** (Yang, Qiao, Lee; Computers & Security 2024) — [10.1016/j.cose.2024.103909](https://doi.org/10.1016/j.cose.2024.103909) — closest SOC-specific UQ paper found; not LLM-based.
- **`talpini2024uqnids` — Enhancing trustworthiness in ML-based NIDS with uncertainty quantification** (J. Reliable Intelligent Environments 2024) — [10.1007/s40860-024-00238-8](https://doi.org/10.1007/s40860-024-00238-8)
- **Gap evidence:** Q4b (352 records) returned no paper on calibrating LLM triage verdicts against analyst labels.

### 4.5 Theme 5 — Memory Poisoning, IOC Stores & HITL SIEM Rule Tuning
- **`chen2024agentpoison` — AgentPoison** (Chen, Xiang, Xiao, Song, Li; NeurIPS 2024; 128 cites) — [arXiv:2407.12784](https://arxiv.org/abs/2407.12784); DOI 10.52202/079017-4136 †
- **`zou2025poisonedrag` — PoisonedRAG** (Zou, Geng, Wang, Jia; USENIX Security 2025, pp. 3827–3844) — [USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/zou-poisonedrag) † — 90% ASR with five malicious texts per question in a million-text database. *(Missed by Q5 because it uses "knowledge corruption"; add that term to Q5.)*
- **`dong2025minja` — Memory Injection Attacks on LLM Agents via Query-Only Interaction (MINJA)** (Dong et al.; 2025; arXiv; NeurIPS 2025 per a citing paper — verify) — [arXiv:2503.03704](https://arxiv.org/abs/2503.03704) † — poisoning through ordinary queries only. **This is the threat model for VaultSOC's conditional auto-store; N1 (PROVISIONAL→VERIFIED) is the answer to it.**
- **`wang2024badagent` — BadAgent** (ACL 2024) — [10.18653/v1/2024.acl-long.530](https://doi.org/10.18653/v1/2024.acl-long.530)
- **`kim2025rescuing` — Rescuing the Unpoisoned: Efficient Defense Against Knowledge Corruption Attacks on RAG Systems** (Kim, Lee, Koo; ACSAC 2025) — [10.1109/acsac67867.2025.00093](https://doi.org/10.1109/acsac67867.2025.00093)
- **`huang2025ctimisinfo` — Can LLM-generated misinformation be detected: A study on Cyber Threat Intelligence** (FGCS 2025) — [10.1016/j.future.2025.107877](https://doi.org/10.1016/j.future.2025.107877) — fake CTI as poisoning vector for IOC stores.
- **`wang2026rulepilot` — RulePilot: An LLM-Powered Agent for Security Rule Generation** (ICSE 2026) — [10.1145/3744916.3773249](https://doi.org/10.1145/3744916.3773249)
- **`du2025idsrules` — LLMs for Automated Intrusion Detection Rule Generation in Cyber Range** (IEEE Network 2025) — [10.1109/mnet.2025.3582330](https://doi.org/10.1109/mnet.2025.3582330)
- **`fairbanks2025sigma` — Reflective Beam Search for Automated TTP Extraction and Sigma Rule Generation from CTI** (Fairbanks, Serra; IEEE BigData 2025) — [10.1109/bigdata66926.2025.11401712](https://doi.org/10.1109/bigdata66926.2025.11401712)
- **`paduraru2025playbooks` — Automated Generation of Cybersecurity Response Playbooks via LLMs** (Procedia CS 2025) — [10.1016/j.procs.2025.09.423](https://doi.org/10.1016/j.procs.2025.09.423)
- **Gap evidence:** Q6 returned only 64 records; every rule paper found *generates* rules from CTI. None *tunes existing rules from triage outcomes* behind a human gate or replays against past TP/FP.

### 4.6 Industry / Open-Source Reference Systems
- **Microsoft Agent Framework — FIDES middleware** (2026): ships IFC labels with optional human-approval on violation; production evidence that deterministic gating is the industry direction. [devblog](https://devblogs.microsoft.com/agent-framework/fides/) †
- **Agentic SOC vendors (Radiant Security, Dropzone AI)** — cited by CORTEX as end-to-end investigation products; claims are marketing, not peer-reviewed. Mention only as motivation.
- **Benchmarks:** AgentDojo (injection), CyberSOCEval (Meta/CrowdStrike), CTIBench, CyberMetric, ALERT-BENCH (§7).
- **Not verified this session:** Microsoft Security Copilot, Cortex XSIAM, LimaCharlie, Shuffle, TheHive, Tines, SecBench, MiniScope, f-secure. Leave them out of the paper or cite vendor docs directly.

---

## 5. Novelty Delta & Reviewer #2 Differentiation

### 5.1 Confirmed Gaps in Prior Art
| Gap ID | Unsolved Problem in Prior Work | Closest Papers | How VaultSOC Solves It |
|---|---|---|---|
| G1 | SOC-triage agents are evaluated for accuracy only; their tool access is unscoped and they are not tested under injection carried in telemetry | `tsegai2026aida`, `wei2025cortex`, `chen2026refine` | Zero-credential agent + gateway-enforced PBAC with `read`/`intel_write`/HITL-`write` lanes |
| G2 | Agent access-control defenses are evaluated on generic office/e-banking tasks, not on security telemetry that is adversary-authored by construction | `shi2025progent`, `debenedetti2026camel`, `costa2025fides`, `wu2025isolategpt` | Same class of guarantee, evaluated on SOC alerts where *every* log field is attacker-influenceable |
| G3 | Triage feedback loops assume clean labels / clean memory | `chen2026refine` (explicitly out of scope), `dong2025minja`, `chen2024agentpoison` | TTL IOC DB, lookup-first, PROVISIONAL→VERIFIED promotion (N1) |
| G4 | No calibration of LLM triage verdicts against analyst ground truth; verbalized confidence is known to be overconfident | `xiong2024uncertainty`, `tsegai2026aida` (confidence not thresholded), `yang2024bayesiansoc` (non-LLM) | Deterministic evidence caps + live ECE vs. HITL verdicts |
| G5 | LLM rule work generates rules from CTI; none closes the loop from triage outcomes to gated rule tuning with replay | `wang2026rulepilot`, `fairbanks2025sigma`, `du2025idsrules` | HITL-gated per-rule SPL/Sigma tuning; shadow dry-run replay (N3) |
| G6 | Taint/IFC not applied to SOC case identifiers (spoofed ticket IDs in logs) | `costa2025fides`, `debenedetti2026camel` | Taint-aware evidence checks on `INC` IDs *(Planned: N2)* |

### 5.2 Honest Overlaps & How We Differentiate
| Closest Paper | What Overlaps | Exact Technical Difference in VaultSOC |
|---|---|---|
| `shi2025progent` | Deterministic tool-call allow/deny policies | Policies bound to SOC playbooks and analyst-authored (not LLM-generated); credentials live only in the gateway; HITL-only write lane |
| `debenedetti2026camel` / `costa2025fides` | Deterministic injection defense; data-flow labels | VaultSOC does not need a privileged planner LLM; uses a narrower, cheaper mechanism (playbook lanes + targeted taint on case IDs). Must admit weaker generality |
| `wu2025isolategpt`, `singh2026mcpsecure` | Mediating gateway/hub between LLM and tools | Domain policy (SOC lanes), SOC-specific evaluation, coupling of authorization with confidence capping |
| `beurerkellner2025patterns` | "Restrict agents to bounded tasks" design principle | VaultSOC is a concrete, evaluated instance of that principle in SOC — cite it as motivation |
| `chen2025ithelma` | "Playbook-driven" LLM security agent | **Unverified** — read full text; likely playbooks guide reasoning, not access control. If so, state the difference explicitly |
| `tsegai2026aida` / `wei2025cortex` | Tool-grounded multi-step SOC triage, evidence ledgers | VaultSOC adds the security envelope (PBAC, caps, gated memory); report triage quality on ALERT-BENCH to compete on their ground |
| `chen2026refine` | Learning from analyst dispositions | Poisoning-aware promotion + human-gated writes + replay validation |

### 5.3 Top 3 Reviewer Risks & Mitigations
1. **Risk:** "PBAC is a static Progent policy; novelty is engineering." → **Mitigation / Experiment:** Build an *injection-in-telemetry* suite (payloads in process command lines, email bodies/headers, Zeek fields, spoofed `INC` IDs) in AgentDojo style; report attack success rate and utility for no-gateway, prompt-only guardrail, Progent-style allowlist, and VaultSOC. Include adaptive attacks following `zhan2025adaptive`.
2. **Risk:** "Confidence caps are hand-tuned heuristics; ECE on a small HITL set is noise." → **Mitigation / Experiment:** Reliability diagrams, ECE + Brier, risk–coverage (auto-close rate vs. missed-attack rate) against raw verbalized confidence, a consistency/hybrid estimator, and a conformal threshold à la `barbero2022transcend`; ablate each cap; bootstrap CIs.
3. **Risk:** "941k events from ATT&CK Evaluations are scripted emulations with unrealistic base rates; per-event counts inflate scale." → **Mitigation / Experiment:** Report per-alert metrics, add ALERT-BENCH (AIT-LDSv2/Wazuh) as an external benchmark, report base rates, and run a MINJA-style poisoning campaign against the IOC DB with and without N1.

---

## 6. Target Publication Venue Matrix

Ranks and turnarounds not confirmed in this session are marked Unverified. Check the Scopus **Sources** page (CiteScore percentile) and the CORE portal before you finalize.

| Venue | Publisher | Type | Rank / Quartile | Page Limit | Turnaround | Fit (1–5) | Min. Experimental Bar | Example Recent Papers (2023–2026) |
|---|---|---|---|---|---|---|---|---|
| AISec (with ACM CCS) | ACM | Workshop | Unverified | Unverified (check 2027 CFP) | ~2 months (Unverified) | 5 | Working system + injection eval + one baseline | `greshake2023indirect` (AISec 2023); AISec 2026 held 15 Nov 2026, The Hague |
| ACSAC | ACM/ACSA | Conference | CORE A (per third-party listing; Unverified) | Unverified | 2026 deadline 26 May per myhuiban (Unverified) | 5 | Deployed-style system, artifacts (Available/Functional/Reproduced badges) | `kim2025rescuing` (ACSAC 2025) |
| RAID | Springer/ACM (Unverified) | Conference | CORE A, CCF B (third-party listing) | Unverified | 2026: submit 16 Apr, notify 10 Jul (third-party) | 4 | Sound measurement, public tools/data encouraged | — |
| USENIX Security '27 | USENIX | Conference | Top-tier | 13 pages body + Open Science appendix | Cycle 2 due 26 Jan 2027 | 3 (needs strong adaptive-attack eval) | Adaptive attacks, large eval, artifacts | `liu2024formalizing`, `zou2025poisonedrag` |
| ACM CCS | ACM | Conference | Top-tier | 12 pages main + Open Science appendix | 2 cycles/year | 3 | Same as USENIX | `chen2025secalign` (CCS 2025) |
| IEEE SaTML | IEEE | Conference | Unverified | Unverified | Unverified | 4 | Principled ML-security contribution | `debenedetti2026camel` (SaTML 2026) |
| IEEE S&P | IEEE | Conference | Top-tier | Unverified | 2027 deadline 10 Nov 2026 (third-party) | 2 | Very high | `wu2026datapermissions`, `liu2025datasentinel` |
| Computers & Security | Elsevier | Journal | Unverified (check Scopus) | No strict limit (Unverified) | Unverified | 5 | Full system + thorough eval | `yang2024bayesiansoc` (2024) |
| Digital Threats: Research and Practice (DTRAP) | ACM | Journal | Unverified | Field Notes 1,000–1,500 words; full articles Unverified | Unverified | 4 | Requires real threats and reproducible results | — |
| Journal of Cybersecurity and Privacy | MDPI | Journal (OA) | Unverified | — | Fast (Unverified) | 3 | Moderate | `srinivas2025aisoc`, `palma2025loganalysis`, `torstensson2026riskdriven` |
| IEEE TDSC | IEEE | Journal | Unverified | Unverified | Slow (Unverified) | 4 | Journal-length extension | `THREATPILOT` (TDSC 2026, Scopus Q6) |
| IEEE ICAIC / IEEE GAISS | IEEE | Conference | Unverified (newer venues) | Unverified | Unverified | 3 | Lower bar | Scopus facets: ICAIC 2026 = 9 of Q1's 155 hits; GAISS 2026 = 20 of Q2b's 386 |

**Empirical venue signal from Scopus facets:** for agent access control (Q2b) the top source was IEEE GAISS 2026 (20 papers) and then PMLR; for prompt injection (Q3) it was LNCS, IEEE Access and ACL; for LLM SOC triage (Q1) it was ICAIC 2026. The strongest recent work, though, is on arXiv and at top-4/ACL venues, which is where the reviewers will come from.

### Recommended 2-Step Submission Plan
- **Step 1 (Workshop / Short Paper):** **AISec 2027** (co-located with CCS 2027; watch for a summer 2027 deadline). Submit PBAC + caps + injection-in-telemetry results on the existing 941k-event corpus. A strong alternative is **DTRAP Field Notes**, which suits a short practitioner-oriented write-up.
- **Step 2 (Full Conference / Journal):** **ACSAC 2027** (systems + artifact culture fits VaultSOC) or **Computers & Security**. Add the ALERT-BENCH comparison against AIDA/ReAct baselines, adaptive attacks, N1 poisoning experiment, N3 replay results and calibration ablations. Only aim at USENIX Security / CCS if the adaptive-attack results are strong.

---

## 7. Benchmark & Dataset Takeaways
- **Adopt:** ALERT-BENCH (`tsegai2026alertbench`: AIT-LDSv2 replayed into Wazuh, interactive tool interface). Check its release/licence in the arXiv paper. It gives a head-to-head against five reasoning strategies and AIDA.
- **Keep:** MITRE ATT&CK Evaluations APT29/APT3 and OTRF Security-Datasets (your current corpus). Neither Q7 nor Q7b surfaced peer-reviewed LLM-triage papers using them, which is a small novelty point but also a comparability risk. Cite official URLs and licences from the repositories (not verified here).
- **For injection:** AgentDojo (`debenedetti2024agentdojo`) as the methodological template; Open-Prompt-Injection toolkit from `liu2024formalizing`.
- **For capability context (not triage):** CyberSOCEval, CTIBench (NeurIPS 2024 D&B; 4,610 examples), CyberMetric (IEEE CSR 2024).
- **Metrics reviewers expect:** per-alert Precision/Recall/F1, FNR (missed attacks) at a fixed auto-close rate, FPR, ECE + Brier + reliability diagrams, risk–coverage curves, attack success rate (ASR) and utility under attack, tokens/alert and latency, plus McNemar tests for paired comparisons (as in ALERT-BENCH).

---

## 8. Draft Related Work Paragraphs (Ready for `research/paper/`)

**LLM-Assisted SOC Triage.** LLM support for security operations has moved from analyst-facing assistants, which field studies show are used mainly for sensemaking while analysts keep decision authority~\cite{singh2025llmsoc}, to autonomous, tool-using triage agents. Recent systems decompose investigation across role-specialized agents that query SIEM and threat-intelligence sources~\cite{wei2025cortex}, separate hypothesis, adversarial review and judgment over an append-only evidence ledger~\cite{tsegai2026aida}, or evolve triage "skills" from analyst dispositions~\cite{chen2026refine}. Interactive benchmarks show that common reasoning strategies still miss a large share of attack alerts and that self-revision often overturns correct decisions~\cite{tsegai2026alertbench}, while static benchmarks probe malware- and CTI-reasoning knowledge~\cite{deason2025cybersoceval,alam2024ctibench}; surveys catalogue the wider design space~\cite{srinivas2025aisoc,habibzadeh2026llmsoc}. These works optimize triage quality but treat the agent's tool access, stated confidence and learned knowledge as trusted. VaultSOC keeps their evidence-grounded investigation style and adds the security envelope they omit.

**Least-Privilege Agent Security.** Indirect prompt injection lets any content an agent reads redirect its actions~\cite{greshake2023indirect,liu2024formalizing}, and adaptive attacks defeat most detection- and training-based defenses~\cite{zhan2025adaptive}. Deterministic, system-level defenses have therefore emerged: capability-tracking interpreters~\cite{debenedetti2026camel}, information-flow-controlled planners~\cite{costa2025fides}, programmable privilege policies over tool calls~\cite{shi2025progent}, execution isolation of third-party apps~\cite{wu2025isolategpt}, and runtime access-control layers for MCP tooling~\cite{singh2026mcpsecure,wang2026mcpruntime}. A complementary line argues that provable resistance is realistic only for agents restricted to bounded task classes~\cite{beurerkellner2025patterns}. These defenses are evaluated mostly on general-purpose productivity tasks~\cite{debenedetti2024agentdojo}. VaultSOC instantiates the bounded-agent principle for SOC triage, where every telemetry field is potentially attacker-authored. It binds tool authorization to analyst-authored playbooks enforced by a credential-holding gateway outside the agent, and it evaluates the gateway against injections carried in logs, emails and spoofed case identifiers.

**Confidence Calibration & Safe Feedback Loops.** LLMs' verbalized confidence is systematically overconfident~\cite{xiong2024uncertainty,tian2023calibration}, and security ML has long used rejection or conformal evaluation to abstain under drift~\cite{barbero2022transcend}, with Bayesian uncertainty proposed for SOC anomaly detection~\cite{yang2024bayesiansoc}. Yet LLM triage systems either emit unthresholded confidence~\cite{tsegai2026aida} or binary verdicts~\cite{chen2026refine}. Feedback loops create a second risk: agent memory and retrieval stores can be poisoned through crafted content or even ordinary queries~\cite{chen2024agentpoison,zou2025poisonedrag,dong2025minja}, and LLM-generated fake CTI is hard to detect~\cite{huang2025ctimisinfo}. Meanwhile, LLM-based detection-rule work focuses on generating new rules from CTI~\cite{wang2026rulepilot,fairbanks2025sigma,du2025idsrules}. VaultSOC caps confidence in code by evidence completeness and audits it with ECE against analyst verdicts. It also gates both learning loops: IOC entries expire *(and enter as provisional→verified under N1, planned)*, and rule changes require human approval *(with dry-run replay against past true and false positives under N3, planned)*.

---

## 9. Excluded Papers Log (Brief Audit Trail)
- *Cooperative energy management … fuel cell hybrid electric buses via MARL* (2025) — Q1 false positive on "multi-agent".
- *Temporal adaptive neural ODEs …* (2026), *A Green Hybrid Transformer-based System Log Anomaly Detection* (2027) — no LLM-agent or triage component.
- *ChatEDA*, *FinSphere*, *Lawyer GPT*, *RecAI* (2023–2025) — Q2 noise from `tool*`/`capability*`.
- *Can ChatGPT provide intelligent diagnoses?*, *LHRS-Bot*, *MedGPTEval* (2024–2025) — Q7 noise from `"BOTS"`.
- *Edge-IIoTset*, *CICIoV2024* (2022–2024) — IoT IDS datasets; not SOC/LLM.
- *Optimization-based Prompt Injection Attack to LLM-as-a-Judge* (CCS 2024) — judge setting, not tool-using agents.
- *Poison-RAG* / *Stealthy LLM-Driven Data Poisoning … Recommender Systems* (2025) — recommender domain.
- *SIGMA: Semantic-Grounded … Recommender at AliExpress*, *SIGMA-POI* — name collision with Sigma rules.
- *KubePlaybook*, *GALR*, *E2E-REME* — infrastructure auto-remediation, not security triage.
- *Wang et al. ISSRE 2024*, *Triangle (ASE 2025)* — **provisionally** excluded pending scope check (likely cloud-incident routing).

---

## 10. Verified BibTeX Stubs
See `research/paper/references.bib` (62 entries). DOIs for 44 entries were resolved through the Crossref API on 2026-12-18 and title-matched; the rest come from arXiv/USENIX/NDSS/NeurIPS pages. **Author lists for Crossref entries contain the first three surnames plus `and others`**. Before camera-ready, expand each with `doi2bib` or Crossref `transform/application/x-bibtex`.
