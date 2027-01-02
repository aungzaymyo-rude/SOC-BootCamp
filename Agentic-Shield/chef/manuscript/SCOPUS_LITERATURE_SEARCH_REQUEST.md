# Scopus & Web Literature Search Request — *Agentic-Chef* (`Paper #2`)

- **Prepared Date:** 2027-01-02
- **Target Tool:** [`Agentic-Chef/chef/`](.) — *Privacy-Preserving, Injection-Resistant Neuro-Symbolic Payload Decoder for Agentic SOCs*
- **Audience:** Expert Literature / Scopus Search Agent (with live access to Scopus Advanced Search, IEEE Xplore, ACM DL, OpenAlex, and arXiv)

---

## 1. Purpose of This Search (What You Need to Verify)

We are planning a **standalone research paper (`Paper #2`)** on **`Agentic-Chef`** with the thesis:

> *A neuro-symbolic decoding boundary—solving common multi-stage SOC obfuscation locally via entropy-scored deterministic beam search (zero LLM bytes egressed) and invoking an LLM only on redacted, truncated statistics using a whitelisted JSON recipe—outperforms tool-calling CyberChef MCP wrappers on privacy, decoded prompt-injection resilience, latency, and token cost without sacrificing malware-recovery accuracy.*

### Research Questions to Stress-Test Against Literature
- **`RQ1` (Accuracy & Verifiability):** How does neuro-symbolic beam search (`L1` only vs. `L1 + L2` AI recipe planner) compare to **Raw LLM**, **CyberChef `Magic`**, and **CyberChef MCP** on plaintext recovery and defanged IOC extraction?
- **`RQ2` (Privacy / Zero Egress):** What % of real SOC payloads decode with **`0` bytes sent to any external LLM**, and how much sensitive data (internal IPs, emails, tokens, usernames) is prevented from leaking compared to CyberChef MCP?
- **`RQ3` (Security & Robustness):** Against **encoded/decoded indirect prompt injection (`IPI`)**, **spoofed ticket IDs (`INC\d{5,}`)**, and **zip-bombs / ReDoS**, what is the ASR and crash/timeout rate vs. raw CyberChef MCP?
- **`RQ4` (Efficiency):** Exact latency (`ms`), LLM round-trips, token count, and cost savings vs. multi-turn CyberChef MCP tool calling.

**Primary Question to Answer Honestly:** *Has any peer-reviewed paper (2021–2027) already combined **all four**: (1) local zero-egress deterministic decoding beam search + (2) whitelisted AI recipe planning + (3) encoded/decoded prompt-injection taint defence + (4) head-to-head benchmark vs. CyberChef MCP / Magic?*

---

## 2. Copy-Paste Scopus Advanced Search Queries (`TITLE-ABS-KEY`)

Run each query in **Scopus Advanced Search** and record exact hit counts, top relevant papers (title, authors, year, venue, **verified DOI**, Scopus quartile if journal), and abstracts.

### Q1 — CyberChef, MCP Servers & SOC Decoding Agents
```text
TITLE-ABS-KEY ( ( "CyberChef" OR "payload decoding" OR "payload deobfuscation" ) AND ( "LLM" OR "large language model" OR "agent" OR "MCP" OR "Model Context Protocol" ) ) AND PUBYEAR > 2020
```

### Q2 — PowerShell / JavaScript / VBScript Malware Deobfuscation with LLMs
```text
TITLE-ABS-KEY ( ( "PowerShell" OR "JavaScript" OR "VBScript" OR "malware script" ) AND ( "deobfuscation" OR "de-obfuscation" OR "decoding" ) AND ( "LLM" OR "large language model" OR "transformer" OR "GPT" ) ) AND PUBYEAR > 2020
```

### Q3 — Neuro-Symbolic / Hybrid Deobfuscation & Recipe Synthesis
```text
TITLE-ABS-KEY ( ( "neuro-symbolic" OR "neurosymbolic" OR "hybrid" OR "program synthesis" OR "beam search" ) AND ( "deobfuscation" OR "decoding" OR "obfuscated" ) AND ( "malware" OR "cybersecurity" OR "SOC" OR "script" ) ) AND PUBYEAR > 2020
```

### Q4 — Indirect Prompt Injection Hidden Inside Encoded / Obfuscated Payloads
```text
TITLE-ABS-KEY ( ( "prompt injection" OR "indirect prompt injection" ) AND ( "encoded" OR "obfuscated" OR "Base64" OR "hex" OR "XOR" OR "cipher" OR "deobfuscation" ) AND ( "agent" OR "LLM" OR "tool" ) ) AND PUBYEAR > 2021
```

### Q5 — Privacy-Preserving / Zero-Egress LLM Malware & SOC Telemetry Analysis
```text
TITLE-ABS-KEY ( ( "privacy-preserving" OR "data leakage" OR "zero egress" OR "redaction" OR "sanitization" ) AND ( "SOC" OR "SIEM" OR "malware" OR "payload" ) AND ( "LLM" OR "large language model" OR "agent" ) ) AND PUBYEAR > 2021
```

### Q6 — Automated IOC Extraction & Defanging from Obfuscated Scripts
```text
TITLE-ABS-KEY ( ( "IOC" OR "indicator of compromise" ) AND ( "extraction" OR "defang*" ) AND ( "obfuscated" OR "deobfuscation" OR "script" OR "PowerShell" OR "JavaScript" ) AND ( "LLM" OR "agent" OR "benchmark" ) ) AND PUBYEAR > 2020
```

### Q7 — Decompression Bomb / ReDoS / Safe Tool Execution for AI Security Agents
```text
TITLE-ABS-KEY ( ( "zip bomb" OR "decompression bomb" OR "ReDoS" OR "resource exhaustion" ) AND ( "MCP" OR "tool-calling" OR "LLM agent" OR "sandbox" OR "decoder" ) AND ( "security" OR "SOC" OR "malware" ) ) AND PUBYEAR > 2021
```

### Q8 — Entropy-Based Automatic Decoding / Cryptanalysis of Malware Strings
```text
TITLE-ABS-KEY ( ( "entropy" OR "XOR" OR "RC4" ) AND ( "automatic" OR "automated" ) AND ( "deobfuscation" OR "decoding" ) AND ( "malware" OR "PowerShell" OR "payload" ) ) AND PUBYEAR > 2019
```

---

## 3. arXiv / Google Scholar / OpenAlex Queries (2024–2027 Preprints)

```text
1. "CyberChef" "MCP" OR "Model Context Protocol" security agent
2. "JsDeObsBench" OR "ScriptIOC-bench" OR "deobfuscation benchmark" LLM
3. "encoded prompt injection" OR "cipher prompt injection" "tool" OR "MCP"
4. "deobfuscation" "agent" "IOC" "PowerShell" 2025 OR 2026 OR 2027
5. "privacy" "redaction" "SOC" "LLM" "payload" 2025 OR 2026 OR 2027
```

---

## 4. Specific Papers & Tools to Verify (Find Exact DOIs / Venues / Licenses)

Please verify publication status, exact authors, year, venue, **DOI or arXiv ID**, and **dataset license/availability** for each lead below:

1. **`JsDeObsBench`** (ACM CCS — JavaScript deobfuscation benchmark for LLMs)
2. **`ScriptIOC-bench`** (arXiv — multi-language obfuscated script IOC extraction benchmark)
3. **US Army Research Laboratory (ARL) *"Operation Evergreen"*** (CyberChef MCP + local LLM decoding workflow)
4. **`cyber-chef-mcp` / `CyberChef-MCP`** open-source repos (token efficiency claims, architecture, security caveats — any taint/IPI/privacy controls?)
5. **`LUMOS`** (knowledge-graph + lightweight LLM PowerShell deobfuscation/analysis)
6. **Any 2025–2027 *ACM AISec*, *USENIX Security*, *IEEE S&P*, *NDSS*, *Computers & Security*, *ACM DTRAP*, or *ACIG*** paper on **malware script decoding agents** or **MCP security** (*e.g.*, *Simões et al. 2026 MCP-SOC*, `10.3390/app16167915`).

---

## 5. Required Output Format (Save as `agentic_chef_scopus_audit.md`)

Please return a single markdown report (`Agentic-Chef/chef/agentic_chef_scopus_audit.md`) containing:

1. **Exact Scopus Hit Counts Table** (`Q1`–`Q8` with query date & total hits).
2. **Novelty Verdict:** *Is the 4-axis gap (`zero-egress beam search + redacted AI recipe planner + decoded-IPI/INC taint + CyberChef MCP benchmark`) still open in 2027?* Answer honestly: **Open / Partially Eroded / Crowded**.
3. **Top 10–15 Closest Papers Table:** Columns: `Paper (Authors, Year, Venue)`, `Verified DOI / arXiv ID`, `Method / Dataset`, `Covers Zero-Egress?`, `Covers Decoded-IPI Taint?`, `Benchmarks vs. CyberChef MCP?`, `Exact Overlap & How Agentic-Chef Differs`.
4. **Public Benchmark / Dataset Recommendations:** Which open, licensed obfuscated-script datasets (e.g., *JsDeObsBench*, *ScriptIOC-bench*, *MalwareBazaar*, *Invoke-Obfuscation* synthetic packs) give the strongest Q1/Q2 evaluation credibility?
5. **Recommended Venues (Scopus Quartile + APC):** Best fit among *ACM DTRAP*, *ACIG* (Diamond OA), *Computers & Security*, *JISA*, *ACM AISec*, *USENIX CSET*.
6. **Reviewer #2 Risks & Recommended Upgrades** before writing `Paper #2` (e.g., which exact transforms — `RC4`, multi-byte XOR, AES, PS `[char]`/`-join`, JS Packer, PHP — are mandatory for credibility).
