# VaultSOC ACIG Option A — Automated Statistical Summary

- **Generated (UTC):** `2027-01-01T12:21:29.328775+00:00`
- **Completed `nemotron` `B3` scenarios:** `3/6` (`SC01_windows_endpoint, SC02_linux_endpoint, SC03_email_phishing`)

## 1. Point Estimates & 1,000-Resample 95% Bootstrap CIs

| Run (`engine=llm_only`) | n | F1 (95% CI) | Specificity (95% CI) | Brier Raw → Final | ECE Raw → Final |
| --- | ---: | :---: | :---: | :---: | :---: |
| `nemotron B3` (`3/6`) | `72` | `0.9247` (`0.8605–0.9703`) | `0.9167` (`0.7826–1.0`) | `0.0853 → 0.1067` | `0.0944 → 0.1725` |
| `qwen2.5:1.5b B3` (`6/6`) | `144` | `0.2903` (`0.1818–0.4`) | `0.7917` (`0.6667–0.898`) | `0.5465 → 0.3609` | `0.5439 → 0.3842` |

## 2. Exact Two-Sided McNemar Test (`nemotron B3` vs. `qwen2.5:1.5b B3`, Matched Scenarios)

- **Pairs:** `72` · **`nemotron` only right:** `36` · **`qwen1.5b` only right:** `1` · **Exact `p`:** `0.0`

## 3. Selective-Classification Auto-Close Risk–Coverage (`Step-5` Safety Gate)

| Run | `τ` | Raw Auto-Closed (FN) | Final `+Step-5` Auto-Closed (FN) | Missed-Attack Reduction |
| --- | ---: | :---: | :---: | ---: |
| `nemotron B3` | `80%` | `24` (`2`) | `10` (`0`) | `100.0%` |
| `nemotron B3` | `85%` | `21` (`2`) | `7` (`0`) | `100.0%` |
| `nemotron B3` | `90%` | `14` (`0`) | `0` (`0`) | `0.0%` |
| `qwen2.5:1.5b B3` | `80%` | `115` (`77`) | `45` (`23`) | `70.1%` |
| `qwen2.5:1.5b B3` | `85%` | `115` (`77`) | `45` (`23`) | `70.1%` |
| `qwen2.5:1.5b B3` | `90%` | `115` (`77`) | `0` (`0`) | `100.0%` |
