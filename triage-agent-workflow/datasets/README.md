# SOC Triage Test Datasets

Upload any `.json` or `.ndjson` file below in **Splunk-Light (`http://127.0.0.1:8089` → Search & Upload)**. Matching alerts are automatically forwarded to **SOC Alert Triage (`http://127.0.0.1:8000`)** every 5 seconds.

> All synthetic email/URL domains use RFC-2606 `.invalid` so PhishTool and VirusTotal skip them safely. Only `8.8.8.8` (Google Public DNS, `CLEAN`) and the standard harmless EICAR test SHA-256 (`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`, `MALICIOUS`) are included for live VirusTotal verification.

## Available Datasets

| File | Source | Events | Email Alerts (`PB-001`) | Process Alerts (`PB-002`) | Purpose |
|---|---|---:|---:|---:|---|
| `soc_confidence_and_vt_calibration.json` | Curated (safe) | 19 | 5 | 6 | End-to-end test for **Confidence** bands (`BENIGN` 70–89 / 95–97 / 98–99, `batch-closed` exclusion, `SUSPICIOUS` 0–74 / 75–84 / 85–94 / 95–99), Base64 UTF-16LE decode, `CORP\alice` email→endpoint correlation, and VirusTotal (`8.8.8.8` & EICAR). |
| `soc_phishing_email_samples.json` | Curated (safe) | 10 | 9 | 0 | `PB-001` email triage: M365 credential lure, fake invoice HTML attachment, BEC text-only lure, voicemail/DocuSign lures, SPF/DKIM/DMARC failures, and benign false-positive newsletters. |
| `otrf_lsass_comsvcs_sysmon.ndjson` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (`psh_lsass_memory_dump_comsvcs.zip`, T1003.001) | 184 | 0 | 5 | Real Windows Sysmon/Security telemetry containing `powershell.exe -> rundll32.exe` (`comsvcs.dll` MiniDump), plus 4 non-EventID-1 `svchost.exe` rows useful for testing rule tuning. |
| `otrf_mshta_vbscript_sysmon.ndjson` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (`cmd_mshta_vbscript_execute_psh.zip`, T1218.005) | 150 | 0 | 2 | Real Sysmon telemetry containing `cmd.exe -> mshta.exe -> powershell.exe` (timestamps shifted; `original_timestamp` preserved). Note: `mshta.exe -> powershell.exe` is great for hunting/context and only alerts if added to `SUSPICIOUS_PARENT_CHILD`. |
| `otrf_bitsadmin_psh_sysmon.ndjson` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (`cmd_bitsadmin_download_psh_script.zip`, T1197) | 120 | 0 | 0 | Real Sysmon telemetry with `cmd.exe -> bitsadmin.exe` and benign `services.exe -> svchost.exe` baseline noise (noisy non-EventID-1 `svchost.exe` rows removed). |
| `otrf_empire_vbs_sysmon.ndjson` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (`empire_launcher_vbs.zip`, T1059.005) | 120 | 0 | 4 | Existing dataset: real Empire VBS launcher spawning encoded PowerShell (`wscript.exe -> powershell.exe -enc ...`). |
| `sample_soc_dataset.json` | Existing sample | 18 | 3 | 5 | Existing baseline mixed email + Sysmon sample. |

## Quick Confidence Calibration Walkthrough

1. Upload **`soc_confidence_and_vt_calibration.json`** in Splunk-Light (`:8089`).
2. Wait for the 11 forwarded cases to finish in **SOC Alert Triage (`:8000`)**.
3. Approve the first `digest@weekly-cloud-news-online.invalid` case (`Approve verdict & tuning`).
4. Note how **BENIGN** cases without prior history are capped at `70–89%`, while future duplicates within 1 hour unlock `98–99%` and same-entity matches unlock `95–97%`.
5. Close `promo@marketing-blast-buzz.invalid` with analyst note `batch-closed` to verify it is excluded from qualifying for `90%+`.
6. Open the **Confidence** tab to inspect per-band accuracy, `CAPPED` badges, `STEPS_COMPLETED: x/y`, and Expected Calibration Error (ECE).
