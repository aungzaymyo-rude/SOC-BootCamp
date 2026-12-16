import os
import json
from datetime import datetime, timedelta

OUT = "/ingested_logs"
os.makedirs(OUT, exist_ok=True)


def write_jsonl(filename, records):
    path = os.path.join(OUT, filename)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    print(f"[+] Wrote {len(records)} events -> {path}", flush=True)


def generate_stream_http():
    # Mirrors BTL1 Splunk Investigation 1 (CMS Admin POST Brute Force)
    base = datetime(2026, 11, 10, 13, 40, 0)
    passwords = [
        "admin", "password", "123456", "joomla", "batman", "superman",
        "cerulean1", "winter2026", "letmein", "qwerty", "P@ssw0rd2026!"
    ]
    rows = []
    # Background benign GET traffic
    for i in range(15):
        rows.append({
            "timestamp": (base + timedelta(seconds=i * 12)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "src_ip": f"10.10.1.{50 + (i % 5)}",
            "dest_ip": "192.168.250.70",
            "http_method": "GET",
            "uri": "/joomla/index.php",
            "status": 200,
            "http_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "form_data": ""
        })
    # Attacker automated POST brute force
    for idx, pw in enumerate(passwords):
        ts = base + timedelta(seconds=200 + idx * 3)
        rows.append({
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "src_ip": "40.80.148.42",
            "dest_ip": "192.168.250.70",
            "http_method": "POST",
            "uri": "/joomla/administrator/index.php",
            "status": 303 if pw == "P@ssw0rd2026!" else 200,
            "http_user_agent": "Python-urllib/3.12 (HydraSim)",
            "form_data": f"username=admin&passwd={pw}&option=com_login&task=login"
        })
    write_jsonl("stream_http.json", rows)


def generate_fortigate_utm():
    # Mirrors BTL1 Splunk Investigation 2 & 3 (Acunetix Web Vuln Scan + Malware UDP Port 6892)
    lines = [
        '2026-11-10 13:15:02 date=2026-11-10 time=13:15:02 devname=cerulean-fgt01 level=alert type=utm subtype=ips srcip=40.80.148.42 srccountry="United States" dstip=192.168.250.70 dstport=80 url_domain="imreallynotbatman.local" action=detected severity=high attack="HTTP.URI.SQL.Injection" attackid=12098 ref="http://www.fortinet.com/ids/VID12098" msg="applications3: Acunetix Web Vulnerability Scanner detected"',
        '2026-11-10 13:15:09 date=2026-11-10 time=13:15:09 devname=cerulean-fgt01 level=alert type=utm subtype=ips srcip=40.80.148.42 srccountry="United States" dstip=192.168.250.70 dstport=80 url_domain="imreallynotbatman.local" action=detected severity=critical attack="Apache.Struts.Remote.Code.Execution" attackid=43129 ref="http://www.fortinet.com/ids/VID43129" msg="vulnerability: Web server directory traversal and scanner probe"',
        '2026-11-10 14:02:11 date=2026-11-10 time=14:02:11 devname=cerulean-fgt01 level=alert type=utm subtype=app-ctrl srcip=192.168.250.100 srccountry="Reserved" dstip=198.51.100.201 dstport=6892 proto=17 appcat="Botnet" app="Cerber.Ransomware.UDP" crlevel=critical action=blocked severity=critical msg="Malicious UDP C2 beacon on port 6892"',
        '2026-11-10 14:03:00 date=2026-11-10 time=14:03:00 devname=cerulean-fgt01 level=notice type=utm subtype=webfilter srcip=192.168.250.100 dstip=198.51.100.201 dstport=80 action=allowed severity=low msg="URL belongs to an allowed category"',
    ]
    path = os.path.join(OUT, "fortigate_utm.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[+] Wrote {len(lines)} events -> {path}", flush=True)


def generate_sysmon():
    # Mirrors BTL1 Splunk Investigation 3 (Masquerading osk.exe in non-System32 path, EventCode 1, 3, 7)
    base = datetime(2026, 11, 10, 14, 1, 0)
    fake_sha256 = "7A4B9F2E8C1D3A5B6E9F0A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6E7F8A9B0C1D"
    events = [
        {
            "timestamp": base.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "host": "WE8105DESK",
            "EventCode": 1,
            "User": "CERULEAN\\bob.smith",
            "ParentImage": "C:\\Program Files\\Microsoft Office\\Office16\\WINWORD.EXE",
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe /c powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
            "SourceIp": "192.168.250.100",
            "Hashes": "SHA256=1111111111111111111111111111111111111111111111111111111111111111"
        },
        {
            "timestamp": (base + timedelta(seconds=15)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "host": "WE8105DESK",
            "EventCode": 1,
            "User": "CERULEAN\\bob.smith",
            "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "Image": "C:\\Users\\bob.smith\\AppData\\Local\\Temp\\osk.exe",
            "CommandLine": "\"C:\\Users\\bob.smith\\AppData\\Local\\Temp\\osk.exe\" --encrypt-sim",
            "SourceIp": "192.168.250.100",
            "Hashes": f"MD5=ABCDEF1234567890ABCDEF1234567890,SHA256={fake_sha256}"
        },
        {
            "timestamp": (base + timedelta(seconds=18)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "host": "WE8105DESK",
            "EventCode": 7,
            "User": "CERULEAN\\bob.smith",
            "Image": "C:\\Users\\bob.smith\\AppData\\Local\\Temp\\osk.exe",
            "ImageLoaded": "C:\\Users\\bob.smith\\AppData\\Local\\Temp\\osk.exe",
            "Hashes": f"SHA256={fake_sha256}"
        },
        {
            "timestamp": (base + timedelta(seconds=25)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "host": "WE8105DESK",
            "EventCode": 3,
            "User": "CERULEAN\\bob.smith",
            "Image": "C:\\Users\\bob.smith\\AppData\\Local\\Temp\\osk.exe",
            "Protocol": "tcp",
            "SourceIp": "192.168.250.100",
            "DestinationIp": "203.0.113.50",
            "DestinationPort": 80
        }
    ]
    for i in range(12):
        events.append({
            "timestamp": (base + timedelta(seconds=30 + i * 2)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "host": "WE8105DESK",
            "EventCode": 3,
            "User": "CERULEAN\\bob.smith",
            "Image": "C:\\Users\\bob.smith\\AppData\\Local\\Temp\\osk.exe",
            "Protocol": "udp",
            "SourceIp": "192.168.250.100",
            "DestinationIp": f"198.51.100.{200 + (i % 4)}",
            "DestinationPort": 6892
        })
    write_jsonl("sysmon_xml.json", events)


def generate_suricata():
    # Mirrors BTL1 Splunk Investigation 3 & 4 (Suricata JSON alerts, CVE probe, external IP lookup)
    rows = [
        {
            "timestamp": "2026-11-10T13:15:10.000Z",
            "event_type": "alert",
            "src_ip": "40.80.148.42",
            "dest_ip": "192.168.250.70",
            "dest_port": 80,
            "status": 404,
            "severity": 2,
            "alert": {
                "action": "allowed",
                "signature": "ET SCAN Acunetix Web Vulnerability Scanner v11.0 Detected",
                "category": "Web Application Attack",
                "severity": 2
            },
            "http": {"hostname": "imreallynotbatman.local", "url": "/joomla/acunetix-wvs-test-for-some-inexistent-file"}
        },
        {
            "timestamp": "2026-11-10T13:16:04.000Z",
            "event_type": "alert",
            "src_ip": "40.80.148.42",
            "dest_ip": "192.168.250.70",
            "dest_port": 80,
            "status": 200,
            "severity": 1,
            "alert": {
                "action": "allowed",
                "signature": "ET EXPLOIT Joomla SQLi Attempt CVE-2015-7297",
                "category": "Attempted Administrator Privilege Gain",
                "severity": 1
            },
            "http": {"hostname": "imreallynotbatman.local", "url": "/joomla/index.php?option=com_contenthistory&view=history&list[select]=1"}
        },
        {
            "timestamp": "2026-11-10T14:01:25.000Z",
            "event_type": "alert",
            "src_ip": "192.168.250.100",
            "dest_ip": "203.0.113.50",
            "dest_port": 80,
            "status": 200,
            "severity": 3,
            "alert": {
                "action": "allowed",
                "signature": "ET POLICY External IP Lookup via api.ipify.org",
                "category": "Potentially Bad Traffic",
                "severity": 3
            },
            "http": {"hostname": "api.ipify.org", "url": "/?format=text"}
        }
    ]
    write_jsonl("suricata_eve.json", rows)


def generate_win_security():
    # Mirrors BTL1 Event Log Analysis Lab (4624 -> 4672 -> 4720 -> 4732 -> 4624/4672 escalation chain!)
    rows = [
        {"timestamp": "2026-11-10T14:05:00.000Z", "host": "WE8105DESK", "EventCode": 4625, "Account_Name": "Administrator", "Logon_Type": 10, "Status": "0xC000006A", "Source_Network_Address": "40.80.148.42"},
        {"timestamp": "2026-11-10T14:05:05.000Z", "host": "WE8105DESK", "EventCode": 4625, "Account_Name": "Guest", "Logon_Type": 10, "Status": "0xC0000072", "Source_Network_Address": "40.80.148.42"},
        {"timestamp": "2026-11-10T14:05:20.000Z", "host": "WE8105DESK", "EventCode": 4624, "Account_Name": "Administrator", "Logon_Type": 10, "Logon_ID": "0x25A036D", "Source_Network_Address": "40.80.148.42"},
        {"timestamp": "2026-11-10T14:05:21.000Z", "host": "WE8105DESK", "EventCode": 4672, "Account_Name": "Administrator", "Logon_ID": "0x25A036D", "Privileges": "SeDebugPrivilege SeTakeOwnershipPrivilege SeBackupPrivilege"},
        {"timestamp": "2026-11-10T14:06:10.000Z", "host": "WE8105DESK", "EventCode": 4720, "Subject_Account": "Administrator", "Account_Name": "ServiceeAccount", "Message": "A user account was created"},
        {"timestamp": "2026-11-10T14:06:22.000Z", "host": "WE8105DESK", "EventCode": 4732, "Subject_Account": "Administrator", "Account_Name": "ServiceeAccount", "Group_Name": "Administrators", "Message": "A member was added to a security-enabled local group"},
        {"timestamp": "2026-11-10T14:07:05.000Z", "host": "WE8105DESK", "EventCode": 4624, "Account_Name": "ServiceeAccount", "Logon_Type": 10, "Logon_ID": "0x25A99F1", "Source_Network_Address": "40.80.148.42"},
        {"timestamp": "2026-11-10T14:07:06.000Z", "host": "WE8105DESK", "EventCode": 4672, "Account_Name": "ServiceeAccount", "Logon_ID": "0x25A99F1", "Privileges": "SeDebugPrivilege SeTakeOwnershipPrivilege"},
        {"timestamp": "2026-11-10T14:09:40.000Z", "host": "WE8105DESK", "EventCode": 4634, "Account_Name": "ServiceeAccount", "Logon_ID": "0x25A99F1", "Message": "An account was logged off"}
    ]
    write_jsonl("win_security.json", rows)


def main():
    generate_stream_http()
    generate_fortigate_utm()
    generate_sysmon()
    generate_suricata()
    generate_win_security()
    print("[+] All BTL1 Lab 05 SIEM datasets generated for Splunk auto-ingestion!", flush=True)


if __name__ == "__main__":
    main()
