# Scopus & Journal Publishability Assessment — *VaultSOC* (`ACIG Option A`)

- **Assessment Date:** 2027-01-01
- **Manuscript Evaluated:** [Manuscript/ACIG_OptionA/](file:///workspaces/SOC-BootCamp/Manuscript/ACIG_OptionA/) (`6,114` body words, `0` US spelling hits across `00`–`07`, `60` verified IEEE references `[1]`–`[60]`, `3` 300-DPI figures with alt text, `10` horizontal-only tables)
- **Target Journal:** *Applied Cybersecurity & Internet Governance* (**ACIG**), NASK National Research Institute — **Diamond Open Access** (no APCs, CC BY), **indexed in Scopus (SJR Q3 tracker) and DOAJ** *(verified 2027-01-01 via web check; verify exact latest quartile on Scopus/SCImago prior to formal submission)*.

---

## 1. Executive Verdict (Brutally Honest)

| Stage | Verdict | Probability Estimate (Informal Reviewer View) |
| --- | --- | --- |
| **Today (with partial `Table 6` & pending `B0–B2`/`S0–S2`)** | **Not yet submittable** (desk-reject or major-revision guaranteed due to `[TBD]` cells in Tables 6, 7, 9). | Low — wait until runs finish |
| **After `B3` (`SC01–SC06`) + `B0–B2` + `S0–S2` + stats/charts** | **Strong Accept / Minor-to-Moderate Revision fit for ACIG (Scopus Q3, Diamond OA)** and competitive for applied **Scopus Q2** security venues (e.g., *IEEE Access*, *DTRAP*, *JISA* after stronger baseline/dataset breadth). | **High for ACIG (Q3)** · **Moderate for Q2** · **Needs extra scale/baselines for Q1 (*C&S*, *IEEE S&P*, *USENIX*)** |

**Bottom line:** Your **focused Option A thesis** (*"Deterministic architectural gating — not prompt phrasing or larger models — is what makes LLM-based SOC alert triage secure, calibrated, and governable on adversary-authored telemetry"*) is **genuinely publishable in Scopus-indexed journals**. It solves a timely, concrete operational-security gap (secure + calibrated + auditable LLM SOC triage on real Sigma + offensive agentic/ARTEX telemetry) that bridges **engineering** and **cyber governance**, matching ACIG's interdisciplinary mandate unusually well.

---

## 2. Dimension-by-Dimension Reviewer Scorecard

*(Scored honestly as a strict Scopus peer reviewer — assuming remaining `B3` / `B0–B2` / `S0–S2` runs finish cleanly.)*

| Reviewer Criterion | Score (Current) | Score (Post-Campaign) | Honest Basis (Verified Workspace Facts) |
| --- | :---: | :---: | --- |
| **Scope & Governance Fit (ACIG)** | **9 / 10** | **9.5 / 10** | Directly addresses AI governance, verifiable least privilege, human accountability (HITL-only write lane), digital sovereignty (local CPU SLMs), and national/enterprise SOC deployment (`Table 10`). |
| **Novelty / Contribution Clarity** | **7.5 / 10** | **8 / 10** | Cohesive 3-pillar framing (`PBAC` + `N2` taint, `Step-5` deterministic evidence caps, `N1`/`N3` trust-gated feedback loops). Incremental relative to *CaMeL*/*Fides*/*Progent* individually, **novel in unifying all three for SOC SIEM triage + offensive agentic/ARTEX telemetry (`PB-012`)**. |
| **Technical & Security Rigour** | **8 / 10** | **8.5 / 10** | Real zero-credential gateway, dual-lane token auth verified live (`HTTP 401` on read-token writeback), `N2` regex & `body_text` bugs caught live and patched, `N3` `SourceImage` fallback + untriaged `OPEN`-alert review gate hardened. |
| **Empirical Evidence & Completeness** | **5 / 10** | **8 / 10** | **Strong verified pieces already on disk:** `B_SIEM` rule-only (`Spec=0.0%, FPR=100%`), `M0/M1/M2` poisoning (`80.0%` vs `0.0%`), `Task 5 S3` live **`35/35` (`0.0%` ASR)**, `RQ4` `qwen2.5:1.5b` **`144/144` (`ΔBrier=-0.1856, ΔECE=-0.1423`)**, `SC05` `3B` pilot (`F1=1.00`), `SC01` `nemotron` **`24/24` (`F1=0.933, Spec=1.000`)**. **Missing:** `SC02–SC06` `B3`, `B0–B2`, `S0–S2`, McNemar + bootstrap CIs. |
| **Dataset Quality & Scale** | **6.5 / 10** | **7 / 10** | **Pros:** 6 balanced domains (`144` alert cases = `96` TP + `48` alert-firing benign FP; `2:1` TP:BFP), `1,145` zero-overlap Sigma rules, real ThreatDefence ARTEX/agentic detections. **Limitation:** `n=144` (24/domain) is modest for Q1 statistical power; relies on a deterministic Digital Twin for enterprise CMDB/IdP/ITSM context. |
| **Scientific Honesty & Balance** | **9 / 10** | **9.5 / 10** | Explicitly reports **where VaultSOC hurts** (`SC01 nemotron`: `Brier 0.0731→0.0993`, `16` hurt / `1` helped), **where `1.5B` fails** (`FN=78/96`, `F1=0.2903`), **real bugs caught live** (`body_text` `6/7→7/7`), and **reproduced archetypes vs. closed SaaS**. Reviewers strongly reward this transparency. |
| **Formatting, Language & Refs** | **9 / 10** | **9.5 / 10** | Cloned directly from ACIG's official Word 2023 template, `6,114` body words (inside `6,000–8,000`), `0` US spelling hits (`00`–`07`), `0` vertical table borders, alt text on figures, `60` verified IEEE refs (`0` missing access dates). |

---

## 3. Target Journal & Scopus Tier Comparison

| Venue | Publisher / Model | Scopus Status / Est. Tier | Fit for *VaultSOC* | Main Gap / Extra Work Needed |
| --- | --- | --- | --- | --- |
| ***Applied Cybersecurity & Internet Governance* (ACIG)** *(Primary Target)* | NASK National Research Institute · **Diamond OA ($0 APC)** | **Indexed (Scopus SJR Q3 tracker & DOAJ)** | **EXCELLENT (9.5/10)** — Explicitly values interdisciplinary applied AI security + governance + practical deployability. | Finish `SC02–SC06` `B3`, `B0–B2`, `S0–S2`, stats/charts, merge `01–08`, fill AI tool version & funding placeholders. |
| ***ACM Digital Threats: Research and Practice* (DTRAP)** | ACM · Hybrid / OA options | Scopus Q2 (verify current) | **HIGH** — Practitioner-oriented SOC & defensive threat research fits strongly. | Would benefit from a larger alert pack (`n >= 300–500`) or small human-analyst timing/trust study + external replay (e.g., *ALERT-BENCH* subset). |
| ***Journal of Information Security and Applications* (JISA)** | Elsevier · Hybrid ($0 subscription path) | Scopus Q1/Q2 (verify current) | **MEDIUM-HIGH** — Likes formal security architectures + ablation tables. | Stronger statistical power (`n >= 300`), explicit adaptive attacker evaluation, and multi-run variance (`≥3` seeds/runs) across `B0–B3`. |
| ***Computers & Security*** | Elsevier · Hybrid ($0 subscription path) | Scopus Q1 | **MEDIUM** — Top applied-security venue; very high bar on dataset realism & scale. | Typically expects real enterprise/SOC logs (or live red-team / user study), `≥2` frontier + local models across *all* ablations, and formal security proofs or *CaMeL*-style IFC guarantees. |
| ***IEEE Access* / *Security and Privacy* (Wiley)** | IEEE / Wiley · OA / Hybrid | Scopus Q2 (verify current) | **HIGH** — Fast turnaround; welcomes solid systems-and-evaluation papers. | Standard `IEEE Access` APC (`~$2,000+`, unless institutional waiver); ACIG gives you **Scopus + DOAJ at $0 APC**. |
| **Security Workshops (*ACM AISec*, *USENIX CSET*, *ESORICS* workshops)** | ACM / USENIX / Springer | DBLP / Scopus proceedings | **HIGH** — Ideal fast-track venue for an early shorter version (`6–8` pages). | Would require condensing prose; note: avoid duplicate publication with ACIG. |

---

## 4. What Could Trigger a Reviewer Rejection (and Exact Fixes)

| Reviewer Objection | Severity | Status / How to Eliminate It |
| --- | :---: | --- |
| **1. "`[TBD]` cells or incomplete experiments"** | Fatal (Desk Reject) | Complete `SC02–SC06` `B3` (`task-3454` running now), `B0–B2` ablations, and `S0–S2` postures before submission. |
| **2. "Small sample size (`n=144`, `24` per domain)"** | High (Major Rev.) | Report **exact Wilson/bootstrap 95% CIs + McNemar p-values** on every delta (`B3` vs `B0–B2`, `B3` vs `B_SIEM`), and explicitly frame `n=144` as a **stratified 2:1 balanced multi-domain benchmark** rather than production-volume prevalence. *(Optional Q2 upgrade: expand with `--all-alerts` or external *ALERT-BENCH* sample.)* |
| **3. "Digital Twin is synthetic — not live enterprise CMDB/IdP"** | Medium-High | Already disclosed honestly in `§6.3`. Strengthen by stating clearly that **Sigma attack & benign-FP telemetry comes from real public attack datasets**, while the Digital Twin strictly standardises missing enterprise enrichment behind real PBAC tool adapters. |
| **4. "No comparison against published systems (*AIDA*, *CORTEX*, *Progent*)"** | High | Already solved via **reproduced architectural archetypes** (`B_SIEM`, `B0–B2`, `S0–S2`, `M0–M2`) measured on identical telemetry (`§3.2b` of `ACIG_PLAN.md`). Explain explicitly *why* closed SaaS / Office sandboxes cannot be run apples-to-apples on SIEM telemetry. |
| **5. "Step-5 caps hurt `nemotron` on `SC01` (`Brier 0.0731→0.0993`)"** | Medium (If hidden!) / **Strength (If explained!)** | **Never hide this.** Frame as a central scientific insight: *deterministic caps enforce a conservative safety–sharpness trade-off — dramatically rescuing miscalibrated/under-parameterised models (`1.5B`: `-0.1856`, pre-fix `3B`: `-0.1203`) at a small sharpness cost on already-accurate models.* Suggest **confidence-aware / model-tier ceiling tuning** in Future Work. |
| **6. "Different models mixed across tables (`1.5B`, `3B`, `nemotron`)"** | High | Keep **Tables 6, 7, and 9 strictly single-model** (`nvidia/nemotron-3.5-lightning:free`, or one consistent fast Cloud API model across `B0–B3` + `S0–S2`), while keeping **`qwen2.5:1.5b` (`144/144`)** and **`SC05 qwen2.5:3b` pilot** cleanly isolated in **`§5.3` / `§5.5` (`RQ4`)**! |
| **7. "Missing author/funding/AI-disclosure specifics"** | Administrative Reject | Fill `[Placeholder]` in `07_Declarations_and_AI_Disclosure.docx` (exact grant/no-funding statement + exact AI assistant name/version) and author metadata before uploading. |

---

## 5. Practical "Ship Gate" Checklist (Ready to Submit to ACIG)

- [ ] **All 6 `B3` scenarios completed (`SC01`–`SC06`, `144/144`, `>= 95%` LLM coverage)** on one consistent model (`Table 6` filled, no `[TBD]`).
- [ ] **`B2`, `B1`, `B0` ablations completed** (`Table 7` rows 1–3 filled) + **McNemar p-values & 95% bootstrap CIs** computed.
- [ ] **`S0`, `S1`, `S2` postures executed** via `run_security_s0_s3.py` (`Table 9` rows 1–3 filled; `S3` **`35/35`, `0.0%` ASR** already verified!).
- [ ] **Clean-utility `F1`** populated in `Table 9` row 4 (`S3`) from the completed `B3` micro total.
- [ ] **3 final 300-DPI figures** regenerated from final JSONs with embedded alt text (`wp:docPr/@descr`): reliability diagram (`B0` vs. `B3`), 6-domain `F1`/`Spec` vs. `B_SIEM`, and `S0–S3` + `M0–M2` ASR chart.
- [ ] **`00_Abstract_and_Keywords_Submission_Portal.docx`** updated (`≤ 250` words, zero `[TBD]`, exact final numbers).
- [ ] **`07_Declarations_and_AI_Disclosure.docx`** funding & exact AI tool version filled.
- [ ] **Sections `01`–`08` merged** into `ACIG_OptionA/VaultSOC_ACIG_Submission.docx` (confirm `6,000–8,000` body words, `0` vertical table lines, `0` US spelling hits, page counter `1/N` intact).
- [ ] **Public reproducibility package** (code + `adversarial_suite.ndjson` + `research/results/` + checksums) tagged on GitHub (anonymised link if ACIG requests double-blind review!).

---

## 6. Strategic Recommendation

**Submit to ACIG first (Scopus Q3, Diamond OA, $0 APC) right after completing the Ship Gate above.**
- Your paper's exact blend of **deterministic AI security architecture + operational SOC governance + data-sovereign local SLM feasibility + real offensive agentic/ARTEX detection** is an **unusually strong topical match** for ACIG — far stronger than forcing it prematurely into a Q1 venue that demands `n=500+` enterprise SOC logs and multi-week human analyst user studies.
- After publishing the core architecture & benchmark in **ACIG**, your natural **Q1/Q2 follow-up paper** can reuse the open VaultSOC platform for a **live shadow-mode SOC study with real analysts, conformal risk-control auto-closure (`N9`), and `n >= 500` multi-organisation telemetry**.
