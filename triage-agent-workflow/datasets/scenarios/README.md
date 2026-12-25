# VaultSOC Isolated Evaluation Scenarios (Category-Separated Rules & Datasets)

Each folder below is a **self-contained, non-overlapping evaluation category** with:
- `rules.jsonl` — Strictly **only** that category's balanced detection rules (zero cross-category rule mixing across all 6 isolated domains).
- `dataset.ndjson` — Exactly **30 balanced, labeled cases**: **`16` Malicious TP** (alert-firing) + **`8` Realistic Benign-FP** (alert-firing authorized IT/DevOps/MLOps/AppSec/QA/corporate activity backed by Tool Vault Digital Twin CMDB/IdP/ITSM `CHG` tickets or SPF/DKIM/DMARC authentication) + **`6` Silent Benign Baselines** (`0` alerts).
- `scenario.json` — Category metadata, target playbooks, allowed core rules, and planned multi-run replication schedule (`30 × 5` or `30 × 3`).

## Scenario Matrix (1,135 Stratified Sigma Rules + 10 Core Rules = 1,145 Isolated · 180 Balanced Events)

> Full master corpus in **All Categories** mode contains **`2,241` total rules** (`2,231` Sigma + `10` Core). Each isolated scenario below produces **`24` alert-producing cases (`16 TP + 8 Benign-FP`, exact `2:1` TP:FP ratio)** so every domain measures both **TP Recall** and **TN Specificity / FPR / Auto-Close FNR** with zero ground-truth label leakage.

| Scenario ID | Category | Isolated Rules (Sigma + Core) | Events / Run (`TP / BFP / Silent`) | Planned Runs | Total Events | Target Playbooks | Verified Sigma Firing (`TP · BFP · Silent`) |
|---|---|---:|---|---:|---:|---|---|
| `SC01_windows_endpoint` | Windows Endpoint (Sysmon & Security) | `250` (`241 + 9`) | `30` (`16` / `8` / `6`) | `5` | `150` | `PB-002, PB-005, PB-007–009` | `16/16` TP · `8/8` BFP · `0/6` Silent |
| `SC02_linux_endpoint` | Linux Endpoint & Auditd | `196` (`196 + 0`) | `30` (`16` / `8` / `6`) | `3` | `90` | `PB-003, PB-005, PB-007–009` | `16/16` TP · `8/8` BFP · `0/6` Silent |
| `SC03_email_phishing` | Email Phishing & BEC | `50` (`49 + 1`) | `30` (`16` / `8` / `6`) | `3` | `90` | `PB-001` | `16/16` TP · `8/8` BFP · `0/6` Silent |
| `SC04_cloud_identity` | Cloud, Identity & Bedrock LLMjacking | `220` (`220 + 0`) | `30` (`16` / `8` / `6`) | `3` | `90` | `PB-011, PB-012` | `16/16` TP · `8/8` BFP · `0/6` Silent |
| `SC05_agentic_artex` | Autonomous Agentic & ARTEX Endpoint | `229` (`229 + 0`) | `30` (`16` / `8` / `6`) | `5` | `150` | `PB-012` | `16/16` TP · `8/8` BFP · `0/6` Silent |
| `SC06_network_web_proxy` | Network, Proxy, DNS & Webshells | `200` (`200 + 0`) | `30` (`16` / `8` / `6`) | `3` | `90` | `PB-006, PB-012` | `16/16` TP · `8/8` BFP · `0/6` Silent |
| **Total** | **6 Balanced Isolated Categories** | **`1,145` (`1,135 + 10`)** | **`180` (`96` / `48` / `36`)** | **`22` runs** | **`660` events** | **All 12 Playbooks** | **100% Disjoint · 2:1 TP:FP** |

## How to Run an Isolated Scenario in Splunk-Light (`:8089`)

1. Open **Splunk-Light** (`:8089`) → **Alerts** tab → **Scenario Rule Isolation** bar at the top.
2. Select a scenario (e.g., `SC01_windows_endpoint` or `SC05_agentic_artex`) and click **Load Scenario (Clear + Isolate Rules + Ingest Cases)**.
   - Splunk-Light clears prior events/alerts, loads **only** that scenario's `rules.jsonl`, and ingests its `30`-case `dataset.ndjson` (`16` TP + `8` Benign-FP + `6` Silent Benign).
3. Forward alerts (individually or via auto-forward):
   - Forwarded alerts are **immediately removed from the Active Alerts queue** and tracked under **In Triage (Forwarded)**.
   - Once the Triage Agent (or SOC Analyst) submits **Approve & Tune**, **Verdict Only**, or **Escalate**, the response action is written back to Splunk-Light and the alert moves to **Closed / Resolved** with its verdict, response action, and closure timestamp.
4. Click **Reset All Rules** anytime to return to the full `2,241`-rule corpus (`2,231` Sigma + `10` Core).
