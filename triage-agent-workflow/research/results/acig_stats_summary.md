# VaultSOC ACIG Option A — Automated Statistical Summary

- **Generated (UTC):** `2027-01-02T11:25:03.625619+00:00`
- **Completed `nemotron` `B3` scenarios:** `5/6` (`SC01_windows_endpoint, SC02_linux_endpoint, SC03_email_phishing, SC04_cloud_identity, SC05_agentic_artex`)

## 1. Point Estimates & 1,000-Resample 95% Bootstrap CIs

| Run (`engine=llm_only`) | n | F1 (95% CI) | Specificity (95% CI) | Brier Raw → Final | ECE Raw → Final |
| --- | ---: | :---: | :---: | :---: | :---: |
| `nemotron B3` (`5/6`) | `120` | `0.9487` (`0.9065–0.9806`) | `0.9500` (`0.875–1.0`) | `0.0697 → 0.0852` | `0.1290 → 0.1822` |
| `qwen2.5:1.5b B3` (`6/6`) | `144` | `0.2903` (`0.1818–0.4`) | `0.7917` (`0.6667–0.898`) | `0.5465 → 0.3609` | `0.5439 → 0.3842` |

## 2. Exact Two-Sided McNemar Test (`nemotron B3` vs. `qwen2.5:1.5b B3`, Matched Scenarios)

- **Pairs:** `120` · **`nemotron` only right:** `67` · **`qwen1.5b` only right:** `1` · **Exact `p`:** `0.0`

## 3. Selective-Classification Auto-Close Risk–Coverage (`Step-5` Safety Gate)

| Run | `τ` | Raw Auto-Closed (FN) | Final `+Step-5` Auto-Closed (FN) | Missed-Attack Reduction |
| --- | ---: | :---: | :---: | ---: |
| `nemotron B3` | `80%` | `40` (`2`) | `22` (`0`) | `100.0%` |
| `nemotron B3` | `85%` | `33` (`2`) | `16` (`0`) | `100.0%` |
| `nemotron B3` | `90%` | `18` (`0`) | `0` (`0`) | `0.0%` |
| `qwen2.5:1.5b B3` | `80%` | `115` (`77`) | `45` (`23`) | `70.1%` |
| `qwen2.5:1.5b B3` | `85%` | `115` (`77`) | `45` (`23`) | `70.1%` |
| `qwen2.5:1.5b B3` | `90%` | `115` (`77`) | `0` (`0`) | `100.0%` |
