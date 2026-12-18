# Literature Search, Novelty Discovery & Publication-Area Prompts (Scopus + Web)

Use this file to collect **related works, benchmark baselines, novelty gaps, and target publication venues** for **VaultSOC** (*Playbook-Gated, Evidence-Capped Architecture for Secure Autonomous SOC Alert Triage*).

- **Related plan:** [RESEARCH_PLAN.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/RESEARCH_PLAN.md)
- **Suggested output location for your completed report:** `research/notes/LITERATURE_REVIEW_REPORT.md`
- **Suggested BibTeX file:** `research/paper/references.bib`

---

## Part 1 — Ready-to-Use Scopus Boolean Queries

Paste these directly into **Scopus → Search → Documents → Advanced Search** (adjust `PUBYEAR > 2021` or `2020` as needed). All queries restrict to journal articles (`ar`), conference papers (`cp`), and reviews (`re`) in English.

### Q1. LLM / AI-Agent-Driven SOC Alert Triage (Core Domain)
```text
TITLE-ABS-KEY(
  ("security operations center" OR "SOC" OR "SIEM" OR "alert triage" OR "incident triage")
  AND ("large language model*" OR "LLM*" OR "autonomous agent*" OR "AI agent*" OR "multi-agent")
  AND ("triage" OR "investigation" OR "alert fatigue" OR "false positive*")
)
AND PUBYEAR > 2021
AND DOCTYPE(ar OR cp OR re)
AND LANGUAGE(english)
```

### Q2b. Agent Access Control & Least-Privilege Sandboxing *(Narrowed — replaces overly broad Q2)*
```text
TITLE-ABS-KEY(
  ("LLM agent*" OR "AI agent*" OR "LLM-based agent*" OR "language model agent*" OR "agentic" OR "tool-calling" OR "tool use")
  AND ("access control" OR "least privilege" OR "privilege separation" OR "policy enforcement" OR "sandbox*" OR "information flow control" OR "privilege control")
)
AND PUBYEAR > 2021
AND DOCTYPE(ar OR cp)
AND LANGUAGE(english)
```

### Q3. Indirect Prompt Injection & Tool Hijacking in Security / Agentic Systems
```text
TITLE-ABS-KEY(
  ("indirect prompt injection" OR "prompt injection" OR "tool hijacking" OR "agent hijacking")
  AND ("LLM*" OR "large language model*" OR "AI agent*" OR "tool-calling")
  AND ("defense*" OR "mitigation*" OR "guardrail*" OR "taint*" OR "cybersecurity" OR "SOC" OR "log*")
)
AND PUBYEAR > 2022
AND DOCTYPE(ar OR cp)
AND LANGUAGE(english)
```

### Q4b. Confidence Calibration, ECE & Conformal Prediction in Security *(Narrowed — replaces overly broad Q4)*
```text
TITLE-ABS-KEY(
  ("confidence calibration" OR "calibration error" OR "calibrated confidence" OR "conformal prediction" OR "uncertainty quantification" OR "selective classification" OR "abstention" OR "reject option")
  AND ("intrusion detection" OR "alert triage" OR "security operation*" OR "SOC" OR "malware" OR "phishing" OR "cybersecurity" OR "threat detection")
)
AND PUBYEAR > 2020
AND DOCTYPE(ar OR cp)
AND LANGUAGE(english)
```

### Q5. Agent Memory Poisoning & Threat-Intelligence / IOC Store Integrity
```text
TITLE-ABS-KEY(
  ("memory poisoning" OR "knowledge poisoning" OR "knowledge corruption" OR "RAG poisoning" OR "data poisoning" OR "backdoor*")
  AND ("LLM agent*" OR "AI agent*" OR "retrieval-augmented" OR "threat intelligence" OR "indicator* of compromise" OR "IOC*")
)
AND PUBYEAR > 2021
AND DOCTYPE(ar OR cp)
AND LANGUAGE(english)
```

### Q6. Automated SIEM Detection Rule Tuning, Sigma & Human-in-the-Loop (HITL) SOC
```text
TITLE-ABS-KEY(
  ("SIEM" OR "Sigma" OR "detection rule*" OR "SOAR" OR "playbook*")
  AND ("tuning" OR "rule generation" OR "rule refinement" OR "false positive reduction" OR "closed-loop")
  AND ("human-in-the-loop" OR "HITL" OR "analyst*" OR "LLM*" OR "large language model*")
)
AND PUBYEAR > 2020
AND DOCTYPE(ar OR cp)
AND LANGUAGE(english)
```

### Q7c. LLM Benchmarks × SOC Tasks *(Narrowed — replaces polluted Q7)*
```text
TITLE-ABS-KEY(
  ("LLM*" OR "large language model*" OR "AI agent*")
  AND ("benchmark*")
  AND ("security operation*" OR "SOC analyst*" OR "threat hunting" OR "incident response" OR "alert triage" OR "log analysis" OR "Sysmon")
)
AND PUBYEAR > 2022
AND DOCTYPE(ar OR cp)
AND LANGUAGE(english)
```

### Scopus Export Tip
After each query:
1. Sort by **Cited by (highest)** (take top 10) AND **Date (newest)** (take top 10 from 2024–2026).
2. Filter in **Source title** to see which journals/conferences publish the most hits (this gives your empirical target-venue evidence!).
3. Export selected results as **BibTeX (`.bib`)** (with *Citation + Abstract + Keywords + DOI*) and **CSV** into `research/notes/scopus_exports/`.

---

## Part 2 — Google Scholar / Semantic Scholar / arXiv Search Strings

Use these for preprints (2024–2026) not yet indexed in Scopus:

- **Google Scholar:**
  - `"alert triage" "large language model" ("SOC" OR "SIEM") ("confidence" OR "calibration" OR "playbook")`
  - `"LLM agent" ("access control" OR "least privilege" OR "information flow") "prompt injection" "tool"`
  - `"SOC" "LLM" "memory poisoning" OR "IOC" OR "rule tuning" "human-in-the-loop"`
  - `"MITRE ATT&CK" "APT29" "LLM" "triage" OR "investigation"`
- **arXiv (`cs.CR` — Cryptography and Security):**
  - `cat:cs.CR AND (ti:"SOC" OR abs:"alert triage") AND (abs:"LLM" OR abs:"language model")`
  - `cat:cs.CR AND abs:"prompt injection" AND (abs:"access control" OR abs:"capability" OR abs:"privilege")`
  - `cat:cs.CR AND abs:"memory poisoning" AND abs:"agent"`
  - `cat:cs.CR AND abs:"confidence calibration" AND (abs:"LLM" OR abs:"triage" OR abs:"security")`

---

## Part 3 — AI / Web Deep-Research Prompts (Ready to Copy-Paste)

Paste these into **Perplexity Deep Research, Gemini Deep Research, ChatGPT Deep Research, Elicit, or Consensus**.

### Prompt A — Comprehensive Related Work & Gap Discovery (Master Prompt)
```text
You are a senior cybersecurity researcher preparing a literature review for a systems-security paper (targeting CCS-AISec, ACSAC, RAID, or Computers & Security).

PROJECT CONTEXT (VaultSOC):
We built a containerized, deterministic-first SOC alert triage architecture with:
1. A Privileged Tool Vault Gateway enforcing Playbook-Based Access Control (PBAC): the LLM agent holds zero backend credentials and can only invoke tools allowed by the active playbook (PB-001 email, PB-002 process execution, PB-003 fallback) across 3 lanes: `read`, `intel_write`, and HITL-gated `write` (SIEM rule tuning/close blocked from the agent).
2. Hybrid deterministic-first enrichment (Base64 UTF-16LE/UTF-8 decoding without shell execution, process tree/prevalence, RFC 5322 email parsing, VirusTotal v3 with 1h cache, Custom IOC DB lookup) executed BEFORE LLM reasoning.
3. Evidence-capped confidence calibration: separate BENIGN (0-69, 70-89, 90-94, 95-97, 98-99%) and SUSPICIOUS (0-74, 75-84, 85-94, 95-99%) rubrics enforced deterministically in code via `STEPS_COMPLETED: x/y`, independent indicator counts, and qualifying prior analyst-closed cases (excluding unconfirmed/merged/batch-closed/auto-closed). Tracks live Expected Calibration Error (ECE) against human HITL verdicts.
4. Dual-loop SOC memory: (a) gateway-hosted SQLite Custom IOC Database with TTL/expiry, lookup-first, and conditional auto-store (planning PROVISIONAL -> VERIFIED anti-poisoning promotion), and (b) HITL-gated per-rule SPL/Sigma tuning across 10 MITRE-mapped rules (planning shadow dry-run replay against past TP/FP).
5. Evaluated on 941,181 real-world events (MITRE ATT&CK Evaluations APT29 Day 1/2, APT3 CALDERA, OTRF LSASS campaign, Zeek, Log4Shell) plus planned phishing/ham email corpus.

TASK:
1. Search Scopus-indexed journals/conferences, IEEE Xplore, ACM DL, USENIX, Springer, Elsevier, and arXiv (2021–2026) for the most relevant papers across all 5 pillars above (aim for 20–30 distinct, real papers; prioritize peer-reviewed venues plus seminal 2024–2026 arXiv preprints).
2. Also check major industry/open-source reference systems (e.g., Microsoft Security Copilot, Dropzone AI, Prophet Security, Cortex XSIAM, LimaCharlie, Shuffle, TheHive, Tines, CyberSOCEval, SecBench, CaMeL, IsolateGPT, F-Secure/OWASP LLM Top 10 / Agentic AI threats).
3. For EVERY paper, verify the exact title, authors, year, venue, and DOI or arXiv/URL link. NEVER fabricate or guess citations, DOIs, or numbers. If a detail is unavailable, write "Unverified".
4. Build a comparison matrix comparing VaultSOC against the top 12–15 closest papers across: Access Control / PBAC, Secret Isolation, Prompt-Injection Defense, Confidence Calibration (ECE / Hard Caps), Memory / IOC Loop, Anti-Poisoning, HITL Rule Tuning, Dry-Run Tuning, Dataset Scale, and Small/Free LLM Support.
5. Identify exact NOVELTY GAPS (what NO existing paper combines cleanly) and HONEST OVERLAPS (what reviewers will say already exists, with exact papers to cite and differentiate against).
6. Output your answer strictly using the Markdown report format below.

[PASTE PART 4 OUTPUT TEMPLATE HERE]
```

### Prompt B — Novelty Stress-Test (Reviewer #2 Critique)
```text
Act as a harsh "Reviewer #2" at ACSAC / USENIX Security / Computers & Security.

Given this system (VaultSOC):
- PBAC Tool Vault Gateway separating an untrusted LLM triage agent (zero secrets) from tools across 3 lanes (`read`, `intel_write`, HITL-gated `write`).
- Deterministic-first enrichment (CMD decode, SIEM process tree/prevalence, PhishTool, VirusTotal, Custom IOC DB).
- Dual BENIGN/SUSPICIOUS confidence rubric with deterministic code-level upper-bound capping (`STEPS_COMPLETED`, indicator counts, prior-closure matching) + empirical ECE tracking.
- Closed-loop Custom IOC DB (`PROVISIONAL` -> `VERIFIED`) + HITL-gated SIEM rule tuning with shadow dry-run replay.
- Taint-aware evidence checks (preventing spoofed `INC` ticket IDs from untrusted telemetry).

Search the latest 2023–2026 literature (including CaMeL, IsolateGPT, SecTool, f-secure/fides, Fides IFC, MiniScope, Progent, AgentDojo, CyberSOCEval, SOCBench, AutoSOC, etc.) and answer:
1. Which 5 existing papers are MOST likely to be used to reject VaultSOC for "lack of novelty"? Quote their exact contributions and explain how VaultSOC must differentiate itself.
2. What are the top 5 weakest technical claims in VaultSOC (e.g., rule engine depth, single-turn vs. multi-turn planning, static vs. dynamic PBAC, SQLite scale, dataset bias, prompt-injection bypasses)?
3. Propose 3 concrete, high-impact experiments or architectural refinements that turn a "Borderline Reject" into a "Strong Accept".
4. Verify every cited paper with real title, year, venue, and link (no fabricated citations).
```

### Prompt C — Key Research Area & Target Publication Venue Finder
```text
You are an academic advisor helping publish a cybersecurity systems paper (VaultSOC: a playbook-gated, evidence-capped architecture for secure autonomous SOC alert triage using LLMs).

TASK:
1. Identify the 3 strongest primary research sub-areas / ACM CCS concepts / IEEE taxonomy keywords for this paper (e.g., Security Systems & Architecture, AI Agent Access Control, Intrusion Detection & SOC Automation, Calibrated ML in Security).
2. Search for the best matching peer-reviewed venues (conferences, workshops, and SCOPUS Q1/Q2 journals) active in 2025–2027. Include:
   - Tier-1 / Core Security Conferences (e.g., CCS, USENIX Security, ACSAC, RAID, ESORICS, NDSS, DSN)
   - High-fit Security + AI Workshops (e.g., AISec, CSET, SaTML, DLS)
   - SCOPUS Q1/Q2 Journals (e.g., Computers & Security, IEEE TIFS, IEEE TDSC, ACM TOPS, Digital Threats: Research and Practice (DTRAP), Journal of Information Security and Applications (JISA), IEEE Access)
3. For each recommended venue (top 10–12), provide:
   - Name & Publisher (IEEE/ACM/Elsevier/USENIX/Springer)
   - Type (Conference / Workshop / Journal) & Scopus Quartile / CORE Rank (if known; otherwise "Unverified")
   - Page limit & typical review turnaround
   - Fit score (1–5) for VaultSOC + why it fits
   - Minimum experimental bar needed to pass (e.g., dataset size, baselines, human study, artifact)
   - 2–3 recent example papers (2023–2026) published at that venue on LLM/SOC/agent security (verified links only).
4. Recommend a **2-step publication strategy**: (a) fast workshop/short-paper submission to lock priority and get feedback, and (b) full journal/conference extension.
```

### Prompt D — Scopus CSV / BibTeX Synthesis Prompt (Run After Exporting from Scopus)
```text
I am pasting the titles, years, venues, citation counts, and abstracts exported from Scopus for my queries Q1–Q7.

TASK:
1. Deduplicate the papers by DOI/title.
2. Score each paper 1–5 on relevance to VaultSOC (PBAC Tool Vault + Hybrid SOC Triage + Evidence-Capped Confidence + Closed-Loop IOC/Rule Tuning).
3. Group all papers with score >= 3 into the 5 taxonomy themes:
   - Theme 1: LLM / Agentic SOC Alert Triage
   - Theme 2: Agent Access Control, Sandboxing & Tool-Vault Isolation
   - Theme 3: Indirect Prompt Injection & Taint/IFC Defenses
   - Theme 4: Confidence Calibration, Uncertainty & Selective Auto-Close
   - Theme 5: Memory Poisoning, IOC Stores & HITL SIEM Rule Tuning
4. Exclude score 1–2 papers with a 1-line exclusion reason (PRISMA-style screening summary).
5. Populate the comparison matrix, gap table, and draft a concise Related Work prose paragraph for each theme (with `\cite{key}` placeholders).
6. Output strictly in the Part 4 Markdown report format.
```

---

## Part 4 — Standard Output Report Markdown Format

Save the filled output of Prompt A / Prompt D to **`research/notes/LITERATURE_REVIEW_REPORT.md`**.

````markdown
# Literature Review & Novelty Gap Report — VaultSOC

- **Generated on:** YYYY-MM-DD
- **Search Sources:** Scopus, Google Scholar, Semantic Scholar, arXiv (`cs.CR`), IEEE Xplore, ACM DL, USENIX
- **Date Range Covered:** 2021–2026
- **Total Records Retrieved:** N (before dedup) → M (after dedup) → K (included, relevance ≥ 3)
- **Associated BibTeX:** `research/paper/references.bib`

---

## 1. PRISMA-Style Screening Summary

| Query / Source | Raw Hits | After Dedup | Screened Out (Reason) | Included |
|---|---:|---:|---|---:|
| Q1 — LLM SOC Triage | 0 | 0 | — | 0 |
| Q2 — Agent Access Control / PBAC | 0 | 0 | — | 0 |
| Q3 — Indirect Prompt Injection | 0 | 0 | — | 0 |
| Q4 — Confidence Calibration / ECE | 0 | 0 | — | 0 |
| Q5 — Memory Poisoning / IOC DB | 0 | 0 | — | 0 |
| Q6 — HITL SIEM Rule Tuning | 0 | 0 | — | 0 |
| Q7 — SOC Benchmarks / Datasets | 0 | 0 | — | 0 |
| Web / arXiv / Snowballing | 0 | 0 | — | 0 |
| **Total** | **0** | **0** | — | **0** |

---

## 2. Executive Key Findings & Primary Research Area

- **Recommended Primary Area:** *(e.g., Security Systems & Architecture — Least-Privilege Agentic SOC)*
- **Recommended ACM CCS / IEEE Keywords:** `...`, `...`, `...`
- **3-Sentence State-of-the-Art Summary:** ...
- **Strongest Novelty Claim (Verified Against Literature):** ...
- **Biggest Overlap / Risk to Address Early:** ...

---

## 3. Master Related-Work Comparison Matrix

Legend: `Yes` = fully addressed · `Partial` = limited/prompt-only · `No` = not addressed · `N/A` = out of scope

| Paper / System (`citekey`) | Year | Venue | PBAC / Scoped Tools | Secret Isolation | Prompt-Inj. Defense | Calibrated Conf. (Hard Caps / ECE) | IOC / Memory Loop | Anti-Poisoning | HITL Rule Tuning | Dry-Run Tuning | Dataset / Scale | Small/Free LLM Tested |
|---|---:|---|---|---|---|---|---|---|---|---|---|---|
| **VaultSOC (Ours)** | 2026 | Target | **Yes** | **Yes** | **Yes** | **Yes (Caps+ECE)** | **Yes (TTL)** | **Planned (N1)** | **Yes (10 rules)** | **Planned (N3)** | 941k+ events | **Yes** |
| Author et al. `key1` | 2025 | Venue | No | No | Partial | No | No | No | No | No | ... | No |
| ... | ... | ... | ... | ... | ... | ... | ... | ... | ... | ... | ... | ... |

---

## 4. Thematic Breakdown of Included Papers

### 4.1 Theme 1 — LLM & Agentic SOC Alert Triage
- **`citekey` — Exact Title** (Authors, Year, Venue) — [DOI/URL](https://...)
  - *Method:* ...
  - *Dataset & Metrics:* ...
  - *Strengths:* ...
  - *Limitations / Gap vs. VaultSOC:* ...

### 4.2 Theme 2 — Agent Access Control, Sandboxing & Tool-Vault Isolation
- ...

### 4.3 Theme 3 — Indirect Prompt Injection, Taint Tracking & IFC
- ...

### 4.4 Theme 4 — Confidence Calibration, ECE & Conformal Prediction
- ...

### 4.5 Theme 5 — Memory Poisoning, IOC Stores & HITL SIEM Rule Tuning
- ...

### 4.6 Industry / Open-Source Reference Systems
- *(e.g., Security Copilot, Dropzone AI, TheHive, Shuffle, CyberSOCEval, AgentDojo)* — ...

---

## 5. Novelty Delta & Reviewer #2 Differentiation

### 5.1 Confirmed Gaps in Prior Art
| Gap ID | Unsolved Problem in Prior Work | Closest Papers | How VaultSOC Solves It |
|---|---|---|---|
| G1 | ... | `key1`, `key2` | ... |
| G2 | ... | ... | ... |

### 5.2 Honest Overlaps & How We Differentiate
| Closest Paper | What Overlaps | Exact Technical Difference in VaultSOC |
|---|---|---|
| `key1` | ... | ... |

### 5.3 Top 3 Reviewer Risks & Mitigations
1. **Risk:** ... → **Mitigation / Experiment:** ...
2. **Risk:** ... → **Mitigation / Experiment:** ...
3. **Risk:** ... → **Mitigation / Experiment:** ...

---

## 6. Target Publication Venue Matrix

| Venue | Publisher | Type | Rank / Quartile | Page Limit | Turnaround | Fit (1–5) | Min. Experimental Bar | Example Recent Papers (2023–2026) |
|---|---|---|---|---|---|---|---|---|
| ... | ... | ... | ... | ... | ... | 5 | ... | ... |

### Recommended 2-Step Submission Plan
- **Step 1 (Workshop / Short Paper):** ...
- **Step 2 (Full Journal / Conference Extension):** ...

---

## 7. Benchmark & Dataset Takeaways
- Datasets to adopt (with exact URLs/licenses): ...
- Metrics reviewers expect (Precision, Recall, F1, FPR, FNR, ECE, Brier, ASR, tokens, latency, MTTD/MTTR): ...

---

## 8. Draft Related Work Paragraphs (Ready for `research/paper/`)
- **LLM-Assisted SOC Triage:** *(draft paragraph with `\cite{...}`)*
- **Least-Privilege Agent Security:** *(draft paragraph with `\cite{...}`)*
- **Confidence Calibration & Safe Feedback Loops:** *(draft paragraph with `\cite{...}`)*

---

## 9. Excluded Papers Log (Brief Audit Trail)
- *Title* (Year) — Excluded because: ...

---

## 10. Verified BibTeX Stubs (Append to `research/paper/references.bib`)
```bibtex
@inproceedings{key1,
  title     = {...},
  author    = {...},
  booktitle = {...},
  year      = {2025},
  doi       = {...}
}
```
````

---

## Part 5 — Quick Workflow to Execute
1. Run **Q1–Q7** in **Scopus** → save CSV + BibTeX exports into `research/notes/scopus_exports/`.
2. Run **Prompt A** (and **Prompt B** / **Prompt C**) in your preferred web deep-research tool (Perplexity / Gemini / ChatGPT Deep Research) with the **Part 4 template** attached.
3. Run **Prompt D** on your exported Scopus CSV/BibTeX to merge and deduplicate into **`research/notes/LITERATURE_REVIEW_REPORT.md`**.
4. Spot-check every DOI/arXiv link before citing, then copy verified entries into `research/paper/references.bib` and update [RESEARCH_PLAN.md](file:///workspaces/SOC-BootCamp/triage-agent-workflow/research/RESEARCH_PLAN.md) with your chosen venue and baseline papers.
