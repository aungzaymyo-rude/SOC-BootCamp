# VaultSOC Isolated Evaluation Scenarios (Category-Separated Rules & Datasets)

Each folder below is a **self-contained, non-overlapping evaluation category** with:
- `rules.jsonl` — Strictly **only** that category's detection rules (zero cross-category rule mixing across the entire `1,981`-rule Sigma corpus).
- `dataset.ndjson` — Exactly **20 balanced, labeled cases** (malicious + benign) verified against `rules.jsonl`.
- `scenario.json` — Category metadata, target playbooks, allowed core rules, and planned multi-run replication schedule (e.g., `20 × 5` or `20 × 3`).

## Scenario Matrix (1,981 Sigma Rules + 10 Core Rules = 1,991 Total, Zero Overlap)

| Scenario ID | Category | Rules (Sigma + Core) | Cases / Run | Planned Runs | Total Cases | Target Playbooks | Verified Sigma Recall / FP |
|---|---|---:|---:|---:|---:|---|---|
| `SC01_windows_endpoint` | Windows Endpoint (Sysmon & Security) | `1,346` (`1,337 + 9`) | `20` (`14` mal / `6` ben) | `5` | `100` | `PB-002, PB-005, PB-007–009` | `14/14` TP · `0/6` FP |
| `SC02_linux_endpoint` | Linux Endpoint & Auditd | `196` (`196 + 0`) | `20` (`14` mal / `6` ben) | `3` | `60` | `PB-003, PB-005, PB-007–009` | `14/14` TP · `0/6` FP |
| `SC03_email_phishing` | Email Phishing & BEC | `15` (`14 + 1`) | `20` (`10` phish / `10` ben) | `3` | `60` | `PB-001` | `10/10` TP · `0/10` FP |
| `SC04_cloud_identity` | Cloud, Identity & Bedrock LLMjacking | `47` (`47 + 0`) | `20` (`14` mal / `6` ben) | `3` | `60` | `PB-011, PB-012` | `14/14` TP · `0/6` FP |
| `SC05_agentic_artex` | Autonomous Agentic & ARTEX Endpoint | `229` (`229 + 0`) | `20` (`14` mal / `6` ben) | `5` | `100` | `PB-012` | `14/14` TP · `0/6` FP |
| `SC06_network_web_proxy` | Network, Proxy, DNS & Webshells | `158` (`158 + 0`) | `20` (`14` mal / `6` ben) | `3` | `60` | `PB-006, PB-012` | `14/14` TP · `0/6` FP |
| **Total** | **6 Isolated Categories** | **`1,991` (`1,981 + 10`)** | **`120`** | **`22` runs** | **`440` cases** | **All 12 Playbooks** | **100% Disjoint** |

## How to Run an Isolated Scenario in Splunk-Light (`:8089`)

1. Open **Splunk-Light** (`:8089`) → **Alerts** tab → **Scenario Rule Isolation** bar at the top.
2. Select a scenario (e.g., `SC01_windows_endpoint — 20×5` or `SC05_agentic_artex — 20×5`) and click **Load Scenario (Clear + Isolate Rules + Ingest 20 Cases)**.
   - Splunk-Light clears prior events/alerts, loads **only** that scenario's `rules.jsonl`, and ingests its `20`-case `dataset.ndjson`.
3. Forward alerts (individually or via auto-forward):
   - Forwarded alerts are **immediately removed from the Active Alerts queue** and tracked under **In Triage (Forwarded)**.
   - Once the Triage Agent (or SOC Analyst) submits **Approve & Tune**, **Verdict Only**, or **Escalate**, the response action is written back to Splunk-Light and the alert moves to **Closed / Resolved** with its verdict, response action, and closure timestamp.
4. Click **Reset All Rules** anytime to return to the full `1,991`-rule corpus.
