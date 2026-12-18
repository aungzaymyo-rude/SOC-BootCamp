# VaultSOC Offline Sigma Benchmark & Coverage Report

- **Generated:** 2026-12-18T07:22:00Z
- **Rules Loaded:** `2640` (Windows: `2423`, Linux: `196`, Zeek: `21`) in `7.90s`
- **Total Events Scanned:** `1,172,321` (`12` parse failures) in **`150.55s`** (**`7,787 ev/s`**)
- **Total Rule Hits (pre-dedup):** `37,270` across **`197` unique triggered rules** (Windows: `175`, Linux: `22`, Zeek: `0`)
- **ATT&CK Technique Coverage:** `101` triggered / `331` potential across loaded rules
- **Noisy Rules (`> 500` hits):** `6` | **High/Med Signal Fired (`<= 500` hits):** `149`

## 1. Per-Product Summary

| Product | Events Scanned | Rules Loaded | Unique Rules Fired | Total Hits |
|---|---:|---:|---:|---:|
| `windows` | 939,456 | 2,423 | 175 | 36,849 |
| `linux` | 231,140 | 196 | 22 | 421 |
| `zeek` | 965 | 21 | 0 | 0 |

## 2. Top 20 Loudest Rules (Candidates to Exclude / Tune Before Live Load)

| Hits | Product | Level | Bucket | Rule Title |
|---:|---|---|---|---|
| 11,358 | `windows` | `high` | `windows:cat:ps_module` | Malicious PowerShell Scripts - PoshModule |
| 8,984 | `windows` | `high` | `windows:cat:ps_module` | Suspicious PowerShell Invocations - Specific - PowerShell Module |
| 8,984 | `windows` | `medium` | `windows:cat:ps_module` | Suspicious PowerShell Download - PoshModule |
| 3,961 | `windows` | `medium` | `windows:cat:ps_module` | Alternate PowerShell Hosts - PowerShell Module |
| 620 | `windows` | `informational` | `windows:cat:ps_module` | PowerShell Decompress Commands |
| 539 | `windows` | `informational` | `windows:svc:security` | User Logoff Event |
| 348 | `windows` | `medium` | `windows:cat:network_connection` | Python Initiated Connection |
| 294 | `windows` | `medium` | `windows:cat:file_event` | Potential Binary Or Script Dropper Via PowerShell |
| 226 | `windows` | `high` | `windows:cat:process_access` | Suspicious Svchost Process Access |
| 194 | `linux` | `informational` | `linux:cat:process_creation` | File Deletion |
| 129 | `windows` | `high` | `windows:cat:process_access` | HackTool - CobaltStrike BOF Injection Pattern |
| 98 | `windows` | `high` | `windows:svc:sysmon` | Sysmon Blocked File Shredding |
| 92 | `windows` | `informational` | `windows:cat:process_creation` | Suspicious High IntegrityLevel Conhost Legacy Option |
| 62 | `windows` | `high` | `windows:cat:process_access` | HackTool - SysmonEnte Execution |
| 51 | `linux` | `low` | `linux:cat:process_creation` | Local System Accounts Discovery Attempt - Linux |
| 50 | `windows` | `medium` | `windows:cat:ps_script` | Malicious PowerShell Keywords |
| 50 | `linux` | `informational` | `linux:cat:process_creation` | File and Directory Discovery - Linux |
| 49 | `windows` | `low` | `windows:cat:process_creation` | Non Interactive PowerShell Process Spawned |
| 44 | `windows` | `informational` | `windows:cat:pipe_created` | New PowerShell Instance Created |
| 34 | `linux` | `low` | `linux:cat:process_creation` | Curl Usage on Linux |

## 3. Triggered Linux Sigma Rules (22)

| Hits | Level | Bucket | Techniques | Rule Title |
|---:|---|---|---|---|
| 194 | `informational` | `linux:cat:process_creation` | `T1070.004` | File Deletion |
| 51 | `low` | `linux:cat:process_creation` | `T1087.001` | Local System Accounts Discovery Attempt - Linux |
| 50 | `informational` | `linux:cat:process_creation` | `T1083` | File and Directory Discovery - Linux |
| 34 | `low` | `linux:cat:process_creation` | `T1105` | Curl Usage on Linux |
| 29 | `low` | `linux:cat:process_creation` | `T1007` | Crontab Enumeration |
| 19 | `informational` | `linux:cat:process_creation` | `T1082` | System Information Discovery |
| 9 | `low` | `linux:cat:process_creation` | `T1027` | Decode Base64 Encoded Text |
| 7 | `high` | `linux:svc:auditd` | `T1685` | Auditing Configuration Changes on Linux Host |
| 4 | `low` | `linux:cat:process_creation` | `T1069.001` | Local Groups Discovery Attempt - Linux |
| 4 | `medium` | `linux:cat:process_creation` | `T1105, T1567` | Suspicious Curl File Upload - Linux |
| 3 | `low` | `linux:cat:process_creation` | `T1053.002` | Scheduled Task/Job At |
| 3 | `high` | `linux:svc:auditd` | `T1574.006` | Modification of ld.so.preload |
| 2 | `medium` | `linux:cat:process_creation` | `T1489, T1685` | Disable Or Stop Services |
| 2 | `medium` | `linux:cat:process_creation` | `T1592.004` | Access of Sudoers File Content |
| 2 | `low` | `linux:cat:process_creation` | `—` | Bash Interactive Shell |
| 2 | `high` | `linux:svc:auditd` | `T1547.006` | Loading of Kernel Module via Insmod |
| 1 | `informational` | `linux:cat:process_creation` | `T1016` | System Network Discovery - Linux |
| 1 | `medium` | `linux:cat:process_creation` | `—` | Execution Of Script Located In Potentially Suspicious Directory |
| 1 | `medium` | `linux:cat:process_creation` | `T1036` | Potentially Suspicious Execution From Tmp Folder |
| 1 | `critical` | `linux:cat:network_connection` | `T1059.004` | Linux Reverse Shell Indicator |
| 1 | `low` | `linux:cat:process_creation` | `T1548, T1554` | Linux Setuid Capability Set on a Binary via Setcap Utility |
| 1 | `medium` | `linux:svc:auditd` | `T1584, T1587` | Program Executions in Suspicious Folders |

## 4. Per-Dataset Breakdown

| Group | Dataset | Events | Total Hits | Unique Rules | Rate (ev/s) |
|---|---|---:|---:|---:|---:|
| `windows_zeek` | `apt29_day1_zeek_nashua.zip` | 1,725 | 0 | 0 | 9,965 |
| `windows_zeek` | `apt29_evals_day1_manual.zip` | 196,081 | 3,007 | 85 | 8,036 |
| `windows_zeek` | `apt29_evals_day2_manual.zip` | 587,286 | 3,709 | 95 | 6,174 |
| `windows_zeek` | `apt3_caldera_day1.tar.gz` | 101,904 | 29,891 | 62 | 8,154 |
| `windows_zeek` | `log4shell_sysmon_java.zip` | 487 | 0 | 0 | 12,406 |
| `windows_zeek` | `lsass_campaign_01_logonpasswords.zip` | 53,698 | 242 | 28 | 9,544 |
| `linux` | `malware_cyclopsblink_sysmon` | 80,458 | 7 | 5 | 18,698 |
| `linux` | `malware_acidrain_sysmon` | 15,453 | 210 | 5 | 16,758 |
| `linux` | `malware_awfulshred_sysmon` | 31,564 | 16 | 6 | 18,726 |
| `linux` | `T1003.008_etc_shadow_sysmon` | 11,109 | 4 | 2 | 18,450 |
| `linux` | `T1014_medusa_rootkit_sysmon` | 7 | 0 | 0 | 7,100 |
| `linux` | `T1021.004_ssh_lateral_sysmon` | 1 | 0 | 0 | 2,036 |
| `linux` | `T1027_obfuscated_sysmon` | 15 | 10 | 2 | 5,176 |
| `linux` | `T1053.002_at_exec_sysmon` | 53,953 | 6 | 3 | 18,940 |
| `linux` | `T1053.003_cron_auditd` | 20 | 0 | 0 | 2,791 |
| `linux` | `T1055.008_ptrace_auditd` | 12 | 0 | 0 | 7,169 |
| `linux` | `T1059.004_discovery_sysmon` | 2,447 | 112 | 5 | 7,857 |
| `linux` | `T1082_sysinfo_sysmon` | 1 | 0 | 0 | 1,448 |
| `linux` | `T1098.004_ssh_config_auditd` | 8 | 0 | 0 | 5,124 |
| `linux` | `T1105_curl_ingress_sysmon` | 34 | 38 | 2 | 3,337 |
| `linux` | `T1136.001_useradd_auditd` | 111 | 0 | 0 | 16,317 |
| `linux` | `T1140_base64_auditd` | 7 | 0 | 0 | 4,727 |
| `linux` | `T1190_outbound_java_sysmon` | 12,216 | 4 | 3 | 17,999 |
| `linux` | `T1485_dd_overwrite_auditd` | 1 | 0 | 0 | 2,014 |
| `linux` | `T1547.006_insmod_auditd` | 2 | 2 | 1 | 3,772 |
| `linux` | `T1548.001_chmod_suid_sysmon` | 23,649 | 1 | 1 | 18,281 |
| `linux` | `T1556.003_ebpf_auditd` | 30 | 0 | 0 | 10,727 |
| `linux` | `T1562.001_audit_cfg_auditd` | 11 | 7 | 1 | 5,703 |
| `linux` | `T1562.012_daemon_end_auditd` | 3 | 0 | 0 | 6,518 |
| `linux` | `T1572_ngrok_c2_sysmon` | 13 | 0 | 0 | 8,211 |
| `linux` | `T1574.006_ld_preload_auditd` | 9 | 3 | 1 | 8,779 |
| `linux` | `T1620_memfd_create_auditd` | 6 | 1 | 1 | 9,053 |

## 5. Skipped Rules During Compilation

```json
{
  "filtered_product": 442,
  "missing_product": 63,
  "missing_category_and_service": 16,
  "unsupported_modifier": 3
}
```
