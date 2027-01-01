# Independent Live-Scopus Publishability Audit — *VaultSOC* (`ACIG Option A`)

- **Audit Date:** 2027-01-01
- **Method:** Independent stress-test of the pasted VaultSOC (`ACIG Option A`) assessment against **live Scopus Advanced Search** (Edge, Khon Kaen University — **46 hits** across 2024–2027), **OpenAlex / arXiv API verification** (12 newly published 2026–2027 competitor papers verified with DOIs & abstracts), and **ACIG journal metrics verification**. *(Note: `/workspaces/SOC-BootCamp/Manuscript/ACIG_OptionA/` is not mounted on local `D:\`; this audit evaluates the pasted manuscript summary, numbers, and literature positioning directly against live Scopus.)*

---

## 1. Independent Verdict (Stress-Testing the Pasted Assessment)

| Dimension | Pasted Self-Assessment | Independent Live-Scopus Verdict |
|---|---|---|
| **Publishable in ACIG (Scopus Q3, Diamond OA)?** | High (after Ship Gate) | **Agreed — High**, *provided* you update Related Work with the **2026–2027 Scopus competitors** found below and tighten **3 Reviewer #2 blind spots** (§3). |
| **ACIG Scopus / SJR Verification** | "SJR Q3 tracker, verify before submission" | **Verified:** ACIG (NASK, Poland) is indexed in **Scopus & DOAJ**, Diamond OA (`$0` APC), **SJR ≈ 0.221**, **Q3** in *Computer Science (miscellaneous)* and *Political Science & IR*, CiteScore tracker **~1.5**. |
| **Is the 3-pillar novelty still intact on 2027-01-01 Scopus?** | "Novel vs. CaMeL / Fides / Progent" | **Partially eroded if you only compare against office-agent papers (*CaMeL/Fides/Progent*)!** Live Scopus (2027-01-01) surfaced **6 brand-new 2026 SOC-specific zero-trust / guardrail / RAG-hardening papers** (`SwarmGov-ZT`, `Simões et al. MCP-SOC`, `Koutidis et al. NeMo-Guardrails`, `RAG-H`, `SecOps-Agent`, `Bounded Autonomy Controller`). **Your novelty STILL holds** — none combines **zero-credential PBAC + taint (`N2`) + deterministic evidence-completeness caps (`Step-5`) + trust-gated IOC/rule loops (`N1`/`N3`) + offensive agentic/ARTEX detection (`PB-012`)** — **but you MUST cite and differentiate against these 2026 SOC papers**, not just 2025 office-agent papers. |
| **Q1/Q2 Upgrade Realism** | "Moderate for Q2, Needs extra for Q1" | **Agreed — and actually confirmed by Scopus #1 (`Maseno et al.`, Q1 *Information Processing & Management*, 2026/2027):** focused multi-scenario SIEM-LLM evaluation IS publishable in Q1, *when* sample depth, consistent non-free-tier models, and statistical rigor are airtight. For now, **ACIG (Q3, $0 APC) is the exact right first venue** given `n = 144` and Digital Twin enrichment. |

---

## 2. Newly Published 2026–2027 Scopus & arXiv Competitors You MUST Cite

These **12 verified 2026–2027 papers** were surfaced by live Scopus/arXiv today and were **not** in your earlier 62-paper bibliography. Failing to cite the top 6–8 below is the single biggest preventable novelty risk during ACIG / Scopus peer review:

| Paper (Year, Venue) | Verified DOI / arXiv | Closest Overlap with VaultSOC | Exact Technical Differentiation for VaultSOC |
|---|---|---|---|
| **SwarmGov-ZT** — Chen, Pao & Kao (2026, *Computers*, 15(10), 662) | [10.3390/computers15100662](https://doi.org/10.3390/computers15100662) | **Closest new overlap:** Zero-trust runtime governance for multi-agent cyber response (capability manifests, non-bypassable PEP, HITL thresholds, append-only traces) | Multi-agent coalition trust-fusion framework; lacks **SIEM/Sigma triage over real ARTEX telemetry**, **code-enforced evidence-completeness confidence caps (`Step-5`)**, **`N2` taint tracking**, and **dry-run replay rule tuning (`N3`)**. |
| **Simões et al.** (2026, *Applied Sciences*, 16(16), 7915) | [10.3390/app16167915](https://doi.org/10.3390/app16167915) | **Direct SOC MCP security middleware:** 5-layer MCP defense in SOC pipelines against tool poisoning, indirect prompt injection, confused deputy | Secures MCP tool transport/validation only; does **not** add playbook-scoped zero-credential write lanes (`PBAC`), `Step-5` calibration caps, or poisoning-resistant IOC/rule loops (`N1`/`N3`). |
| **Koutidis et al.** (2026, IEEE CSR, pp. 871–876) | [10.1109/csr69374.2026.11759868](https://doi.org/10.1109/csr69374.2026.11759868) | **Constrained-action SIEM/XDR via NeMo-Guardrails proxy:** targets exact threat of adversarial alert hijacking LLM into rogue SIEM/XDR actions | Relies on NeMo-Guardrails proxy filtering; VaultSOC enforces **deterministic zero-credential PBAC + `N2` taint rules (`0.0%` ASR in `S3`)** alongside calibration (`Step-5`) and memory/rule gating (`N1`/`N3`). |
| **RAG-H** — Ceraku (2026, ECCWS, pp. 155–165) | [10.34190/eccws.25.1.4741](https://doi.org/10.34190/eccws.25.1.4741) | **RAG-hardened SOC CTI:** provenance checks & source-reputation scoring against knowledge-base poisoning & prompt injection | Focuses on CTI RAG ingestion/retrieval; VaultSOC extends poisoning defense to **closed-loop IOC memory (`N1` `PROVISIONAL→VERIFIED` TTL)** + **replay-gated rule tuning (`N3`)** + **PBAC tool isolation**. |
| **SecOps-Agent** — Ma et al. (2026, IEEE CCSB, pp. 344–350) | [10.1109/ccsb71176.2026.11716348](https://doi.org/10.1109/ccsb71176.2026.11716348) | Policy Grounding Engine + RBAC + ATT&CK playbooks + whitelist-only actions + mandatory dry-run validation | Cloud/WAF/K8s incident response; does not address **indirect prompt injection in telemetry (`S0–S3`)**, **confidence calibration (`Step-5`)**, or **IOC memory poisoning (`M0–M2`)**. |
| **Maseno, Sun & Wang** (2026/2027, *Info. Processing & Mgmt.*, Q1) | [10.1016/j.ipm.2026.105394](https://doi.org/10.1016/j.ipm.2026.105394) | Empirical evaluation of LLM-augmented Suricata alerts for SOC decision support (performance, reliability, robustness across 4 scenarios) | Validates publishability of multi-scenario SIEM-LLM empirical evaluation; lacks VaultSOC's **adversarial injection suite (`S0–S3`)**, **PBAC/taint**, **calibration caps**, and **ARTEX agentic attacks**. |
| **Nizamuddin & Sikder** (2026, *Informatics*, 13(9), 146) | [10.3390/informatics13090146](https://doi.org/10.3390/informatics13090146) | Zero-Trust governance for agentic non-human identities & runtime tool control in enterprise cybersecurity | Conceptual/IAM governance framework; supports VaultSOC's **ACIG governance framing** while VaultSOC provides full empirical implementation + ablations. |
| **Sherry, Schreiber & Schreiber** (2026, *Info. & Comp. Sec.*) | [10.1108/ics-05-2026-0264](https://doi.org/10.1108/ics-05-2026-0264) | Bounded Autonomy Controller (BAC) + Escalation Ladder (`L0–L3`) + Decision Packet for AI-vs-AI cyber defense | Qualitative blueprint/case study; great citation to motivate VaultSOC's **governed HITL write lane** and **ARTEX (`PB-012`) AI-vs-AI detection**. |
| **COMA** — Gondhalekar & Patel (2026, IEEE GAISS) | [10.1109/gaiss66401.2026.11779627](https://doi.org/10.1109/gaiss66401.2026.11779627) | Compositional Misleading attacks on Security-RAG SOC copilots using factually true, instruction-free documents | Cite in Limitations / Threat Model — shows why even instruction-free poisoning matters beyond overt prompt injection! |
| **Bindra & Dubey** (2026, Cyber-AI, pp. 339–347) | [10.1109/cyber-ai70573.2026.11755209](https://doi.org/10.1109/cyber-ai70573.2026.11755209) | Agentic HITL framework for calibrated NIDS / SOC risk scoring (XGBoost/ensemble on CICIDS2017) | Classical ML/ensemble calibration rather than **LLM verbalized-confidence capping against SIEM evidence completeness**. |
| **Lan et al.** (2026, arXiv) | [arXiv:2610.20907](https://arxiv.org/abs/2610.20907) | Evaluates **ECE, Brier, and deferral** for prompt-injection defenses across 47,611 examples | Directly supports evaluating **calibration + deferral jointly** rather than raw accuracy alone. |
| **MPBench** — Dash et al. (2026, arXiv) | [arXiv:2606.04329](https://arxiv.org/abs/2606.04329) | Systematic study of memory poisoning in LLM agents (6 attack classes; proves aggressive memory writers are most vulnerable) | Directly motivates VaultSOC's **`N1` write-gated IOC promotion (`80.0% → 0.0%` poisoning)**. |

---

## 3. Three Reviewer #2 Blind Spots Missed by the Pasted Self-Assessment

The pasted assessment already caught the obvious blockers (`[TBD]` cells, `n=144` power, Digital Twin, single-model consistency). Here are **3 deeper critiques** a strict Scopus peer reviewer will still hit if you don't preempt them:

### Blind Spot 1 — The `Step-5` Calibration Paradox (`1.5B` vs. `nemotron`)
- **What a sharp reviewer will notice immediately:** On `qwen2.5:1.5b`, `Step-5` improves Brier (`ΔBrier = -0.1856`) and ECE (`ΔECE = -0.1423`) — *while the model misses 78 of 96 attacks (`F1 = 0.2903`)!* Lowering confidence on a model that is wrong most of the time mechanically improves Brier/ECE. Meanwhile, on the accurate model (`SC01 nemotron`, `F1 = 0.933`), `Step-5` **degraded Brier (`0.0731 → 0.0993`, 16 hurt vs. 1 helped)**.
- **How to fix this cleanly (before submitting):**
  1. Check `Step-5` Brier/ECE across **all 6 domains (`SC01–SC06`) on `nemotron`** once `B3` finishes.
  2. **Do not claim** `Step-5` universally improves Brier score. Frame `Step-5` as **Fail-Safe Evidence-Completeness Bounding (Governance Safety Rail)**: it prevents *unverified high-confidence auto-closure* when mandatory investigative checks are missing, rescuing severely overconfident/degraded SLMs while incurring a small, bounded sharpness penalty on strong models.
  3. Add **selective-classification / risk–coverage numbers** (e.g., *missed-attack rate among alerts exceeding auto-close confidence threshold `τ = 0.85`* with vs. without `Step-5`!). That metric directly measures operational SOC safety where `Step-5` shines even if raw Brier rises slightly!

### Blind Spot 2 — The "Free Cloud API vs. Sovereign Local CPU SLM" Tension
- **The tension:** The governance pitch highlights *"digital sovereignty (local CPU SLMs)"*, yet the headline Tables 6, 7, and 9 rely on **`nvidia/nemotron-3.5-lightning:free`** (a free-tier cloud API that can silently change, rate-limit, or deprecate), while the local CPU `1.5B` model gets `F1 = 0.2903` (unusable in production without escalation).
- **How to fix this cleanly:**
  - Explicitly distinguish **two roles** in §5: (1) *Primary reproducible evaluation model* (`nemotron-3.5-lightning`, with exact model ID, timestamp, temperature, and prompt hash logged), and (2) *Sovereign CPU-SLM feasibility boundary* (`1.5B` proves the lower capacity floor where `Step-5` catches failure via escalation instead of silent overconfident dismissal; `3B` pilot `SC05 F1 = 1.00` shows viability once minimum reasoning capacity is met).
  - If feasible within your timeline, running **`qwen2.5:3b`** (or a local `7B/8B` quantized open model) on at least a cross-domain subset strengthens the sovereign-deployment claim enormously.

### Blind Spot 3 — Double-Blind Anonymisation & Reproducibility Compliance for ACIG
- ACIG runs **strict double-blind peer review**. Ensure:
  - No GitHub usernames, `/workspaces/SOC-BootCamp/` paths, institutional names, or author-identifying repo URLs appear in `01`–`08` or figure metadata/alt text.
  - Use an **anonymised replication link** (e.g., Anonymous GitHub / OSF blind link) for the code + `adversarial_suite.ndjson` + `research/results/` package during review.
  - Confirm `6,000–8,000` body words **after** inserting the completed `Tables 6, 7, 9`, statistical analyses, and the ~6 new 2026 Scopus citations above (you currently have `~1,886` words of headroom at `6,114` words — plenty of room!).

---

## 4. Final Action Priority Order (Before Uploading to ACIG)

1. **Finish the Ship Gate experiments** (`B3 SC02–SC06`, `B0–B2`, `S0–S2`) on one consistent model and compute **McNemar p-values + 95% Wilson/bootstrap CIs** + **auto-close risk–coverage** (to disarm Blind Spot 1).
2. **Add the top 6–8 newly published 2026–2027 Scopus/arXiv papers** (`SwarmGov-ZT`, `Simões et al. MCP-SOC`, `Koutidis et al. NeMo-Guardrails`, `RAG-H`, `SecOps-Agent`, `Maseno et al. IPM`, `MPBench`, `Lan et al.`) into §2 Related Work & your comparison table so no reviewer can claim outdated 2025-only positioning.
3. **Reframe `Step-5` honestly as a safety–sharpness governance rail** (backed by risk–coverage) and clarify the `nemotron` vs. local `1.5B/3B` sovereignty boundary.
4. **Complete ACIG hygiene** (anonymise paths/repos, fill funding + exact AI tool version, keep body inside `6,000–8,000` words, verify all 3 figures at 300 DPI with alt text) and **submit to ACIG** (Scopus Q3, Diamond OA, `$0` APC).
