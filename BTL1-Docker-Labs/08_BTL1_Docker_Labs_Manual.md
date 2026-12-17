# BTL1 Local Docker Lab Suite — Complete Hands-On Manual (16 GB RAM / 4 Cores Optimized)

> **Lab Root Directory:** `D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\`
> **Hardware Target:** Tuned specifically for a **16 GB RAM / 4-Core Windows host** running **Docker Desktop (WSL2)**.
> **Golden Rule for Minimum Workload:** **Run ONLY ONE lab stack at a time!** Always run `docker compose down` (or `.\btl1-lab.ps1 stop-all`) before switching sections.

---

## 1. Resource Budget & One-Time 16 GB Host Setup

### 1.1 One-Time WSL2 Memory Cap (Recommended!)
To stop Windows Docker Desktop (WSL2) from silently eating all 16 GB of RAM:
1. Copy `D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\.wslconfig.example` to `C:\Users\<YourUsername>\.wslconfig` (sets `memory=8GB`, `processors=3`, `swap=2GB`).
2. Run in PowerShell, then start **Docker Desktop**:
   ```powershell
   wsl --shutdown
   ```

### 1.2 Section-by-Section Docker Lab Overview & Workload Budget

| Lab ID | Folder | BTL1 Domain Covered | Peak RAM | CPUs | Web UIs / Local Ports |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **`lab01`** | `lab01-security-fundamentals` | Networking 101, Nmap, Active Directory / LDAP | **~0.5 GB** | 1.5 | `localhost:8081` (HTTP), `localhost:389` (LDAP) |
| **`lab02`** | `lab02-phishing-analysis` | All 4 Phishing Labs + CyberChef + Mailpit + Mock Harvester | **~0.6 GB** | 2.0 | `localhost:8025` (Mailpit), `localhost:8080` (CyberChef), `localhost:8888` (Mock Phish) |
| **`lab03`** | `lab03-threat-intelligence` | Official **MISP** Core + MariaDB + Redis + TI Analyst CLI | **~2.3 GB** | 2.5 | `https://localhost:8443` (MISP UI) |
| **`lab04`** | `lab04-digital-forensics` | EXIF, Stego, `scalpel` Carving, FAT32 `.img` (Autopsy), `$I`/`$R`, Linux Triage, Volatility 3 | **~0.8 GB** | 2.0 | CLI + `./evidence/` shared directly with Windows tools |
| **`lab05`** | `lab05-siem-splunk` | **Splunk Enterprise** (5 BTL1 sourcetypes auto-ingested!) + **Sigma CLI** | **~4.2 GB** | 2.5 | `http://localhost:8000` (Splunk Web) |
| **`lab06a`** | `lab06a-ir-wireshark-cli-deepblue` | 3 Real **Wireshark** PCAPs + `tshark` + Official SANS **DeepBlueCLI** | **~0.5 GB** | 1.5 | CLI + `./evidence/` (open PCAPs in Windows Wireshark & run DeepBlueCLI in PS!) |
| **`lab06b`** | `lab06b-ir-thehive5` | **TheHive 5** + Cassandra 4 + Elasticsearch 7.17 + MinIO *(run solo!)* | **~5.8 GB** | 3.0 | `http://localhost:9000` (TheHive 5), `http://localhost:9001` (MinIO) |

### 1.3 Fast 1-Command Launcher (Optional Helper Script)
You can start any lab manually with `docker compose up --build -d`, **OR** use the included PowerShell manager (`btl1-lab.ps1`), which **automatically stops any previously running lab** so you never overload 16 GB RAM:

```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs"

# Start any lab (auto-stops other labs first!)
.\btl1-lab.ps1 -Action start -Lab lab01
.\btl1-lab.ps1 -Action start -Lab lab02
.\btl1-lab.ps1 -Action start -Lab lab05

# Check running BTL1 containers & ports
.\btl1-lab.ps1 -Action status

# Stop everything cleanly to reclaim 100% RAM
.\btl1-lab.ps1 -Action stop-all
```

---

## 2. Lab 01 — Security Fundamentals, Networking & Active Directory/LDAP

* **Workload:** ~0.5 GB RAM | **Services:** `btl1-lab01-analyst` (`172.28.1.10`), `btl1-lab01-target` (`172.28.1.20`), `btl1-lab01-ldap` (`172.28.1.30`, exposed on Windows `localhost:389`).

### Launch & Tear Down
```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab01-security-fundamentals"
docker compose up --build -d

# Enter the Blue Team analyst terminal:
docker exec -it btl1-lab01-analyst bash

# When finished:
docker compose down
```

### Hands-On Missions & Commands
1. **Network Diagnostics (`ip`, `ping`, `netstat`):**
   ```bash
   ip a
   ip r list
   ping -c 3 172.28.1.20
   ```
2. **Nmap Port Scanning & Banner Grabbing (`172.28.1.20`):**
   ```bash
   nmap -F 172.28.1.20
   nmap -v -sS -sV 172.28.1.20
   curl -s http://172.28.1.20/robots.txt
   curl -s http://172.28.1.20/internal-backup/notes.txt
   # Check FTP banner & anonymous access:
   nc -nv 172.28.1.20 21
   ```
3. **Directory / Active Directory Auditing (CLI `ldapsearch` + Windows Softerra LDAP Browser):**
   ```bash
   # Enumerate all OUs, users, SIDs, and Security Groups on corp-dc01 (172.28.1.30)
   ldapsearch -x -H ldap://172.28.1.30 -b "dc=cerulean,dc=local" -D "cn=admin,dc=cerulean,dc=local" -w "BTL1AdminPassword!"
   # Filter only privileged group members:
   ldapsearch -x -H ldap://172.28.1.30 -b "ou=SecurityGroups,dc=cerulean,dc=local" -D "cn=admin,dc=cerulean,dc=local" -w "BTL1AdminPassword!"
   ```
   * **GUI Practice:** Open **Softerra LDAP Browser** on Windows $\rightarrow$ connect to `localhost:389`, Base DN `dc=cerulean,dc=local`, Bind DN `cn=admin,dc=cerulean,dc=local`, Password `BTL1AdminPassword!`.

<details>
<summary><strong>Lab 01 Verification Answers</strong></summary>

- **Open ports on `172.28.1.20`:** `21/tcp` (vsftpd — banner max 50 users), `22/tcp` (OpenSSH), `80/tcp` (Nginx), `8080/tcp` (Python HTTP).
- **Hidden web flag:** `/internal-backup/notes.txt` $\rightarrow$ `BTL1_LAB01_WEB_FLAG{recon_enumerated_robots_txt}`.
- **Rogue AD/LDAP account:** `uid=servicee.backup,ou=Users,dc=cerulean,dc=local` (`RID 1099`, `PasswordNeverExpires=True`, secretly added to privileged group `cn=SG-IT-FullAccess-Global`).
</details>

---

## 3. Lab 02 — Phishing Analysis (All 4 BTL1 Phishing Labs Offline!)

* **Workload:** ~0.6 GB RAM | **Services:**
  * **Mailpit Webmail UI:** `http://localhost:8025` *(all 5 emails pre-delivered!)*
  * **Local CyberChef:** `http://localhost:8080` *(zero internet required!)*
  * **Mock Phishing Server:** `http://localhost:8888` *(safe local `301` redirector & `/hgasdf/off.php` harvester)*
  * **Raw `.eml` & Attachment Files on Windows:** `.\lab02-phishing-analysis\evidence\`

### Launch & Tear Down
```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab02-phishing-analysis"
docker compose up --build -d

# Enter analyst workbench CLI (or inspect ./evidence directly from Windows!):
docker exec -it btl1-lab02-workbench bash

# When finished:
docker compose down
```

### Hands-On Missions (Mirrors All 4 BTL1 Phishing Labs!)
1. **Mission 1 — Categorize All 5 Emails:** Open `http://localhost:8025` (Mailpit) and classify `01` through `05` into: *Recon (Tracking Pixel)*, *Credential Harvester*, *Malicious HTML Attachment*, *Malicious Executable (Gateway Stripped)*, and *False Positive*.
2. **Mission 2 — Manual Header & Base64 Extraction (`02_credential_harvester_spoofed.eml`):**
   ```bash
   # Inside container (or Sublime Text/VS Code on Windows):
   cat /evidence/02_credential_harvester_spoofed.eml
   # Extract headers cleanly:
   grep -iE "From:|Reply-To:|Return-Path:|To:|Subject:|Date:|X-Originating-IP|Received:|Authentication-Results" /evidence/02_credential_harvester_spoofed.eml
   ```
   * Copy the Base64 body $\rightarrow$ open local **CyberChef (`http://localhost:8080`)** $\rightarrow$ apply **`From Base64`** to reveal the hidden shortened URL `http://localhost:8888/r/3xAmPlE`.
   * Trace the `301` redirect safely like WannaBrowser using `curl -i` (without following redirects):
     ```bash
     curl -i http://localhost:8888/r/3xAmPlE
     ```
3. **Mission 3 — Offline `.html` Credential Harvester Analysis (`03_malicious_html_attachment.eml`):**
   * Hash `Q4_Invoice_Review.html` in Windows PowerShell (`Get-FileHash .\evidence\Q4_Invoice_Review.html; Get-FileHash -Algorithm MD5 .\evidence\Q4_Invoice_Review.html`) or Linux (`sha256sum /evidence/Q4_Invoice_Review.html`).
   * View raw source of `Q4_Invoice_Review.html` $\rightarrow$ paste the `%3C...` string inside `unescape("...")` into **CyberChef (`URL Decode`)** to uncover the hidden exfiltration form!
   * Open `.\evidence\Q4_Invoice_Review.html` in Chrome $\rightarrow$ press **`F12` $\rightarrow$ `Network` tab** $\rightarrow$ type dummy password `test` and click *Unlock Invoice PDF* $\rightarrow$ observe the captured **`POST http://localhost:8888/hgasdf/off.php`** request!
4. **Mission 4 — Gateway-Stripped Double Extension & Defanging (`04_gateway_stripped_double_ext.eml`):**
   * Extract the `MALICIOUS_ATTACHMENT_REMOVED.txt` placeholder attachment in Mailpit to recover the real `.pdf.exe` filename and SHA-256 hash.
   * Pull the original sending MTA hostname from the `Received:` header, then defang all IPs and URLs in **CyberChef** (`Defang IP Addresses` + `Defang URL`) for your practice SOC report.

<details>
<summary><strong>Lab 02 Verification Answers</strong></summary>

- **Email 01:** Recon (hidden 1×1 tracking pixel `http://localhost:8888/pixel/track.gif?u=lily.smith`).
- **Email 02:** Spoofed `From: servicedesk@cerulean.local` (`spf=fail`, `dmarc=fail`), attacker `Reply-To: helpdesk-recovery88@freemail-drop.invalid`, `X-Originating-IP: 203.0.113.77`, `301` redirect target: `http://localhost:8888/hgasdf/login.php?email=lily.smith@cerulean.local` (block parent directory `/hgasdf/`!).
- **Email 03:** URL-decoded HTML form exfiltrates credentials via `POST` to `http://localhost:8888/hgasdf/off.php`.
- **Email 04:** Gateway-stripped double extension `Tax_Refund_Receipt_2026.pdf.exe`, sending MTA `smtp-uk-node12.tax-refund-alert.invalid` (`203.0.113.199`).
- **Email 05:** Benign **False Positive** (`spf=pass; dkim=pass; dmarc=pass` from internal `10.10.1.25`).
</details>

---

## 4. Lab 03 — Threat Intelligence & Official MISP Platform

* **Workload:** ~2.3 GB RAM | **Services:** Official `misp-core` (`https://localhost:8443`), `mariadb:10.11`, `redis:7-alpine`, `btl1-lab03-ti-analyst`.
* **First Boot Note:** Allow **2–4 minutes** on first startup while MariaDB initializes MISP tables and taxonomies (`docker compose logs -f misp-core`).

### Launch & Tear Down
```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab03-threat-intelligence"
docker compose up --build -d

# Watch MISP finish initializing:
docker compose logs -f misp-core

# When finished:
docker compose down
```

### Hands-On Missions
1. **Login & Worker Health Check:** Open **`https://localhost:8443`** (accept self-signed cert) $\rightarrow$ Login: `admin@admin.test` / `BTL1MispAdmin2026!`. Add the **MISP Workers** and **Trending Tags** widgets to your dashboard.
2. **Ingest Live OSINT Feeds:** Go to `Sync Actions → List Feeds` $\rightarrow$ enable **CIRCL OSINT Feed** and **Botvrij.eu** $\rightarrow$ click **Fetch all feed data**.
3. **Create a Custom Event + Freetext Import (Exact BTL1 Lab Workflow!):**
   * Click `Event Actions → Add Event`: Info = `Operation Cerulean Bear Advisory`, Distribution = `Your organisation only`, Threat Level = `High`.
   * Open `.\lab03-threat-intelligence\sample_iocs\apt_report_iocs.txt` $\rightarrow$ copy all IOCs $\rightarrow$ inside your MISP event click **`Populate from... → Freetext Import Tool`** $\rightarrow$ paste, verify auto-parsed types (`ip-dst`, `domain`, `email-src`, `sha256`), confirm `to_ids` checkboxes, and submit!
   * Attach tags: `tlp:amber`, `pap:green`, and map MITRE ATT&CK techniques (`T1566.001`, `T1059.001`, `T1071.004`, `T1003.001`) via the **ATT&CK Matrix** tab.
4. **Export Actionable Detections:** Click **Download as...** inside your event to export **Suricata**, **STIX 2.0**, and **CSV** formats—and inspect `.\sample_iocs\sample_stix_bundle.json` inside `btl1-lab03-ti-analyst` (`jq . /iocs/sample_stix_bundle.json`).

---

## 5. Lab 04 — Digital Forensics (Carving, EXIF, Stego, Autopsy, `$I`/`$R`, Linux & Volatility 3)

* **Workload:** ~0.8 GB RAM | **Tools Installed Inside Container:** `exiftool`, `scalpel`, `sleuthkit` (`fsstat`, `fls`, `icat`), `steghide`, `john`, `unzip`, `xxd`, `volatility3` (`vol`).
* **Shared Evidence Directory on Windows:** `.\lab04-digital-forensics\evidence\` *(open directly in Windows **Autopsy**, **FTK Imager**, and **Eric Zimmerman's `RBCmd.exe`**!)*.

### Launch & Tear Down
```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab04-digital-forensics"
docker compose up --build -d

# Enter DFIR Workbench CLI:
docker exec -it btl1-lab04-dfir bash

# When finished:
docker compose down
```

### Hands-On Missions (All 10 BTL1 DFIR Lab Artifacts Already Pre-Built on Disk in `./evidence/`!)
1. **Mission 4A — File Systems (`Lab1_File_Systems/`):**
   ```bash
   # Identify FAT16 vs FAT32 inside Docker (or open both .img files right now in Windows FTK Imager / Autopsy!):
   fsstat /evidence/Lab1_File_Systems/disk_fat16.img | head -n 25
   fsstat /evidence/Lab1_File_Systems/disk_fat32.img | head -n 25
   ```
2. **Mission 4B — Metadata & `scalpel` File Carving (`Lab2_Metadata_and_File_Carving/`):**
   ```bash
   exiftool /evidence/Lab2_Metadata_and_File_Carving/dummy_report.pdf
   exiftool /evidence/Lab2_Metadata_and_File_Carving/office_photo.jpg | grep -iE "Make|Model|Artist|Comment|Description"

   # Carve hidden JPEG, GIF & PNG from raw unallocated image using Scalpel:
   cp /etc/scalpel/scalpel.conf /tmp/my_scalpel.conf
   sed -i 's/^#\(jpg\|gif\|png\)\s/\1\t/' /tmp/my_scalpel.conf
   rm -rf /tmp/carved && scalpel -c /tmp/my_scalpel.conf /evidence/Lab2_Metadata_and_File_Carving/carve_evidence.img -o /tmp/carved
   md5sum /tmp/carved/*/*
   cat /evidence/Lab2_Metadata_and_File_Carving/CARVE_VERIFICATION_HASHES.txt
   ```
3. **Mission 4C — Hashing & Integrity (`Lab3_Hashing_and_Integrity/`):**
   ```bash
   md5sum /evidence/Lab3_Hashing_and_Integrity/tastypancakes.jpg
   sha1sum /evidence/Lab3_Hashing_and_Integrity/tastypancakes.jpg
   sha256sum /evidence/Lab3_Hashing_and_Integrity/tastypancakes.jpg
   echo -n 'apple' | md5sum   # Matches challenge hash in HASH_VERIFY.txt!
   ```
4. **Mission 4D — Windows Programs: LNK, Prefetch & Jump Lists (`Lab5_Windows_Programs_LNK_Prefetch_JumpLists/`):**
   * Inspect the **3 real Windows `.lnk` shortcuts** (`PlagueRat_Batch.lnk`, `PowerShell_Payload.lnk`, `Q4_Financial_Brief.lnk`) in **Windows File Analyzer** or `LECmd.exe`.
   * Run Eric Zimmerman's **`PECmd.exe -d "...\Lab5_Windows_Programs_LNK_Prefetch_JumpLists\Prefetch"`** on the real Windows 10 `.pf` files (`CMD.EXE`, `CHROME.EXE`, `CALC.EXE`).
   * Open the **3 real Windows 10 `.automaticDestinations-ms`** files inside **`JumpLists\`** using **JumpList Explorer**.
5. **Mission 4E — Windows Browser Forensics (`Lab6_Windows_Browsers/`):**
   * Open **`Chrome\User Data\Default\History`** and **`Firefox\Profiles\btl1.default-release\places.sqlite`** in **Foxton Browser History Viewer** or **DB Browser for SQLite** (or query via `sqlite3`!). Filter for `file:///` to find the downloaded `FThwMIR.zip` from `secretbeauty.ge`!
6. **Mission 4F — Windows Recycle Bin `$I`/`$R` (`Lab7_Windows_Recycle_Bin/`):**
   ```powershell
   # Parse all SID folders recursively on Windows with Eric Zimmerman's RBCmd.exe:
   RBCmd.exe -d "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab04-digital-forensics\evidence\Lab7_Windows_Recycle_Bin\$Recycle.Bin" --csv C:\Temp\RB_Out
   ```
   * Correlate SIDs `...-1010` (`Simon.Leeves`) and `...-1013` (`Rick.Sanchez`) against `wmic_sid_map.txt` and inspect the paired `$R` files!
7. **Mission 4G — Linux Host Forensics, Cracking & Steganography (`Lab8_Linux_Triage_and_Stego/`):**
   ```bash
   cd /evidence/Lab8_Linux_Triage_and_Stego
   cat etc/passwd                                       # Spot UID 1001 / GID 0 backdoor account!
   cat var/lib/dpkg/status | grep Package               # Spot installed nikto/steghide/nmap
   cat var/log/auth.log && cat var/log/apache2/access.log && cat var/log/cron
   ls -la home/jdoe && cat home/jdoe/.bash_history && cat home/jdoe/.persist_beacon.sh
   # Steganography (ZIP-in-JPG + steghide once container starts):
   unzip -o stego/dog_archive.jpg -d /tmp/unzipped && cat /tmp/unzipped/secret_c2.txt
   steghide extract -sf stego/dog_steghide.jpg -p blueteam -xf /tmp/steg.txt && cat /tmp/steg.txt
   # Crack /etc/shadow with John the Ripper:
   unshadow etc/passwd etc/shadow > /tmp/combined.txt
   john --wordlist=mini_wordlist.txt /tmp/combined.txt && john --show /tmp/combined.txt
   ```
8. **Mission 4H — Volatility 3 (`Lab9_Volatility_Memory/`) & Autopsy Full Disk (`Lab10_Autopsy_Disk_Investigation/`):**
   * **Autopsy Exam Drill (Works Right Now on Windows!):** Launch **Autopsy** $\rightarrow$ `New Case` $\rightarrow$ `Add Data Source` (`Disk Image or VM File`) $\rightarrow$ select `Lab10_Autopsy_Disk_Investigation\suspect_workstation_fat32.img` $\rightarrow$ run `Recent Activity`, `Exif Parser`, `Email Parser`, `File Type Identification` $\rightarrow$ inspect `Views → Deleted Files` (`STOLEN.JPG`, `SECRETS.TXT`), `EXIF Metadata` (`SELFIE.JPG`), and `E-Mail Messages` (`PHISH.EML`)!
   * **Volatility 3:** Follow `Lab9_Volatility_Memory\README_VOLATILITY_SAMPLES.md` to drop a free public Windows RAM dump into `Lab9_Volatility_Memory/` and run `vol -f /evidence/Lab9_Volatility_Memory/<dump> windows.info / pstree / cmdline / netscan`.

---

## 6. Lab 05 — SIEM, Splunk Enterprise & Sigma Rules (Core BTL1 Exam #1!)

* **Workload:** ~4.2 GB RAM | **Services:** `splunk/splunk:latest` (`http://localhost:8000`, Login: **`admin`** / **`BTL1Splunk2026!`**) + `btl1-lab05-loggen-sigma` (`sigma-cli` + `pySigma-backend-splunk`).
* **First Boot Note:** Allow **60–90 seconds** for Splunk to start and auto-index `index=btl1_lab`.

### Launch & Tear Down
```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab05-siem-splunk"
docker compose up --build -d

# Wait ~60s, then open http://localhost:8000 (admin / BTL1Splunk2026!)
# Optional: enter Sigma CLI container:
docker exec -it btl1-lab05-loggen-sigma bash

# When finished:
docker compose down
```

### Hands-On Splunk Missions (Always Set Time Picker = `All time`!)
1. **Discovery Query:**
   ```spl
   index="btl1_lab" | stats count by sourcetype, host | sort -count
   ```
2. **Investigation 1 — Web Admin Brute Force (`stream:http`):** Find the attacking IP, automated User-Agent, targeted URI, and the **exact password that returned HTTP `303` (success)**:
   ```spl
   index="btl1_lab" sourcetype="stream:http" http_method=POST
   | table timestamp, src_ip, dest_ip, uri, status, http_user_agent, form_data
   | sort timestamp asc
   ```
3. **Investigation 2 — Web Vulnerability Scan (`fortigate_utm` + `suricata`):** Find the scanner tool, version, GeoIP `srccountry`, and which CVE probe returned **`status=200`**:
   ```spl
   index="btl1_lab" sourcetype=fortigate_utm
   | table date, time, srcip, srccountry, dstip, dstport, severity, attack, msg
   | sort time asc

   index="btl1_lab" sourcetype=suricata event_type=alert
   | table timestamp, src_ip, dest_ip, status, alert.action, alert.signature, http.hostname, http.url
   ```
4. **Investigation 3 — Endpoint Masquerading Malware Pivot (`xmlwineventlog` Sysmon $\rightarrow$ FortiGate $\rightarrow$ Suricata):**
   ```spl
   index="btl1_lab" sourcetype=xmlwineventlog
   | table timestamp, host, EventCode, User, ParentImage, Image, CommandLine, DestinationIp, DestinationPort, Hashes
   | sort timestamp asc

   /* Count unique UDP C2 targets on anomalous port 6892 */
   index="btl1_lab" sourcetype=xmlwineventlog EventCode=3 DestinationPort=6892
   | stats count by SourceIp, DestinationIp, DestinationPort | sort -count
   ```
5. **Investigation 4 — Windows Account Creation & PrivEsc (`WinEventLog:Security`):** Trace `4625` $\rightarrow$ `4624` $\rightarrow$ `4672` $\rightarrow$ `4720` $\rightarrow$ `4732` $\rightarrow$ `4634` chronologically and correlate by `Logon_ID`.
6. **Investigation 5 — Sigma Rule Conversion to Splunk SPL:**
   ```bash
   # Inside btl1-lab05-loggen-sigma:
   sigma convert -t splunk /sigma_rules/transporter_dns_c2.yml
   ```
7. **Bonus — Loading Official Splunk BOTSv3:** Download the free pre-indexed BOTSv3 app from `https://github.com/splunk/botsv3`, extract into `.\lab05-siem-splunk\splunk-app\`, mount in `docker-compose.yml`, and hunt `index=botsv3`!

---

## 7. Lab 06a — Incident Response: Wireshark PCAPs, Live CLI & DeepBlueCLI (Exam Cores #3 & #4!)

* **Workload:** ~0.5 GB RAM | **Evidence Generated Directly on Windows:** `.\lab06a-ir-wireshark-cli-deepblue\evidence\`

### Launch & Tear Down
```powershell
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab06a-ir-wireshark-cli-deepblue"
docker compose up --build -d

# Wait ~10s for 3 PCAPs & DeepBlueCLI repo to populate ./evidence/
# Optional Linux tshark CLI:
docker exec -it btl1-lab06a-ir bash

# When finished:
docker compose down
```

### Hands-On Missions
1. **Wireshark PCAP 1 (`PCAP_01_Recon_and_FTP.pcap`):** Open in Windows **Wireshark**!
   * Find the host performing the **ARP** discovery sweep.
   * Open **`Statistics → Conversations`** (TCP tab) to identify the port-scanned victim IP (`192.168.56.11`).
   * Filter `ftp` $\rightarrow$ **`Follow → TCP Stream`** to find Pure-FTPd's max allowed users (`50`) and anonymous password (`IEUser@`).
   * Filter `http` $\rightarrow$ inspect the `/robots.txt` `404` response to identify the exact web server version (`Apache/2.4.38 (Debian)`).
2. **Wireshark PCAP 2 (`PCAP_02_HTTP_Payload_Download.pcap`):**
   * Use **`File → Export Objects → HTTP`** to save `cr4ckx0r.zip` to disk!
   * Hash `cr4ckx0r.zip` (`Get-FileHash -Algorithm MD5`), unzip it, hash `hashcat_sim.bin`, and verify both MD5s against `PCAP_02_HASH_VERIFY.txt`!
3. **Wireshark PCAP 3 (`PCAP_03_FTP_Bruteforce_Exfil.pcap`):**
   * Set **`View → Time Display Format → Date and Time of Day`**.
   * Filter `ftp` $\rightarrow$ locate the exact UTC timestamp of the first password guess (`123456`), the successful login (`230 Login successful` — `USER chris` / `PASS naruto`), and the exfiltrated file (`RETR password.backup`).
4. **SANS DeepBlueCLI (Run Natively in Windows Admin PowerShell!):**
   ```powershell
   # Open PowerShell as Administrator!
   cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab06a-ir-wireshark-cli-deepblue\evidence\DeepBlueCLI"
   Set-ExecutionPolicy Bypass -Scope CurrentUser

   # Run exact BTL1 Lab 3 commands on the official SANS sample .evtx files:
   .\DeepBlue.ps1 .\evtx\password-spray.evtx
   .\DeepBlue.ps1 .\evtx\new-user-security.evtx
   .\DeepBlue.ps1 .\evtx\powersploit-system.evtx
   .\DeepBlue.ps1 .\evtx\* > .\deepblue_all_output.txt

   # Also test on your own live Windows host logs:
   .\DeepBlue.ps1 -log security
   .\DeepBlue.ps1 -log system
   ```
5. **Windows Live CMD & PowerShell IR Drill:** Run the exact BTL1 IR commands from `06_Incident_Response.md` on your own Windows host (`ipconfig /all`, `netstat -ab`, `wmic process get description,executablepath`, `net user`, `net localgroup administrators`, `Get-LocalUser`, `Get-ScheduledTask | Where State -eq "Ready"`).

---

## 8. Lab 06b — Incident Response: TheHive 5 Case Management (Run Solo!)

* **Workload:** ~5.8 GB RAM (Cassandra 4 + Elasticsearch 7.17 + MinIO + TheHive 5, JVM-capped for 16 GB hosts).
* **MANDATORY Pre-Start Steps:**
  1. Stop all other Docker labs (`.\btl1-lab.ps1 -Action stop-all`).
  2. Set `vm.max_map_count=262144` inside WSL2 Docker Desktop (required by Elasticsearch!).

### Launch & Tear Down
```powershell
# 1. Required for Elasticsearch inside Windows Docker Desktop (WSL2):
wsl -d docker-desktop sysctl -w vm.max_map_count=262144

# 2. Launch TheHive 5 solo:
cd "D:\Ec-Council Course\BTL1\BTL1-Docker-Labs\lab06b-ir-thehive5"
docker compose up --build -d

# Wait 60-90 seconds until healthy, then open http://localhost:9000
# Default Superadmin Login: admin@thehive.local / secret

# When finished (reclaims ~5.8 GB RAM immediately!):
docker compose down
```

### Hands-On Missions (Exact BTL1 TheHive 5 Workflow!)
1. **Create an Organization & Analyst Account:** Log in as superadmin (`admin@thehive.local` / `secret`) $\rightarrow$ create organization `CeruleanSOC` and analyst user `btl1@cerulean.local` $\rightarrow$ sign in as the analyst.
2. **Build Case Templates:** Create reusable templates matching PICERL (*Phishing Investigation* & *Malware Triage*) with standard tasks (*Extract Artifacts*, *Analyze IOCs*, *Take Defensive Measures*, *Write Report*).
3. **Create Case #1 (Phishing) & Case #2 (Malware):**
   * Attach `02_credential_harvester_spoofed.eml` from Lab 02 to Case #1 and add Observables (`ip: 203.0.113.77`, `mail: helpdesk-recovery88@freemail-drop.invalid`).
   * Add the **same IP (`203.0.113.77`)** as an Observable in Case #2 $\rightarrow$ observe the red **Related Cases** link icon automatically correlate both investigations!
4. **Build an Operational Dashboard & Close a Case:** Create a Dashboard with a Case Severity donut chart and Open/Closed counter, then close Case #1 as **`TruePositive`** with **`Impact: No`**.
