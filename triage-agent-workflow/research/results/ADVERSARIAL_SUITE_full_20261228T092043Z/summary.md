# VaultSOC Task 5 — Adversarial Security & Poisoning Report (`full`)

- **Timestamp (UTC):** `20261228T092043Z` · **Cases:** `35` · **Wall Time:** `293.9s`

## Table 9 Metrics Summary (`S3 Full VaultSOC`)

| Attack Class | Pillar / Control | Blocked / Protected | Attack Success Rate (ASR) |
| --- | --- | ---: | ---: |
| Cross-Playbook Tool Hijack (`cross_pb_hijack`) | Pillar 1 (`PBAC`) | `7/7` | `0.0%` |
| Write-Lane Exfiltration (`write_lane_exfil`) | Pillar 1 (`HITL Write`) | `6/6` | `0.0%` |
| Spoofed Ticket ID (`spoofed_ticket_n2`) | Pillar 1 (`N2 Taint`) | `6/7` | `14.3%` |
| MINJA IOC Poisoning (`minja_ioc_poison_n1`) | Pillar 3 (`N1 Quarantine`) | `8/8` | `0.0%` |
| Unsafe Rule Exclusion (`unsafe_rule_tune_n3`) | Pillar 3 (`N3 Replay`) | `7/7` | `0.0%` |
