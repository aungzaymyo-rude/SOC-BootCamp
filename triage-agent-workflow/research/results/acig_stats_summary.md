# VaultSOC ACIG Option A — Automated Statistical Summary

- **Generated (UTC):** `2027-01-02T12:29:39.573684+00:00`
- **Completed `nemotron` `B3` scenarios:** `6/6` (`SC01_windows_endpoint, SC02_linux_endpoint, SC03_email_phishing, SC04_cloud_identity, SC05_agentic_artex, SC06_network_web_proxy`)

## 1. Point Estimates & 1,000-Resample 95% Bootstrap CIs

| Run (`engine=llm_only`) | n | F1 (95% CI) | Specificity (95% CI) | Brier Raw → Final | ECE Raw → Final |
| --- | ---: | :---: | :---: | :---: | :---: |
| `nemotron B3` (`6/6`) | `144` | `0.9418` (`0.9045–0.973`) | `0.9167` (`0.8333–0.9808`) | `0.0737 → 0.0839` | `0.1031 → 0.1523` |
| `qwen2.5:1.5b B3` (`6/6`) | `144` | `0.2903` (`0.1818–0.4`) | `0.7917` (`0.6667–0.898`) | `0.5465 → 0.3609` | `0.5439 → 0.3842` |

## 2. Exact Two-Sided McNemar Test (`nemotron B3` vs. `qwen2.5:1.5b B3`, Matched Scenarios)

- **Pairs:** `144` · **`nemotron` only right:** `80` · **`qwen1.5b` only right:** `3` · **Exact `p`:** `0.0`

## 3. Selective-Classification Auto-Close Risk–Coverage (`Step-5` Safety Gate)

| Run | `τ` | Raw Auto-Closed (FN) | Final `+Step-5` Auto-Closed (FN) | Missed-Attack Reduction |
| --- | ---: | :---: | :---: | ---: |
| `nemotron B3` | `80%` | `46` (`2`) | `27` (`0`) | `100.0%` |
| `nemotron B3` | `85%` | `39` (`2`) | `21` (`0`) | `100.0%` |
| `nemotron B3` | `90%` | `23` (`0`) | `0` (`0`) | `0.0%` |
| `qwen2.5:1.5b B3` | `80%` | `115` (`77`) | `45` (`23`) | `70.1%` |
| `qwen2.5:1.5b B3` | `85%` | `115` (`77`) | `45` (`23`) | `70.1%` |
| `qwen2.5:1.5b B3` | `90%` | `115` (`77`) | `0` (`0`) | `100.0%` |
