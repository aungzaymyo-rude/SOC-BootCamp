"""Unit tests for VaultSOC Milestone 1: log_normalizer & sigma_engine."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SPLUNK_DIR = Path(__file__).resolve().parent
if str(SPLUNK_DIR) not in sys.path:
    sys.path.insert(0, str(SPLUNK_DIR))

from log_normalizer import (  # noqa: E402
    AuditdCorrelator,
    decode_hex_proctitle,
    dispatch_buckets,
    normalize_json_event,
    parse_auditd_line,
    parse_sysmon_xml_line,
)
from sigma_engine import SigmaEngine  # noqa: E402


class TestLogNormalizer(unittest.TestCase):
    def test_decode_hex_proctitle(self):
        # "cat /etc/shadow" with NUL separator
        hex_val = b"cat\x00/etc/shadow".hex().upper()
        self.assertEqual(decode_hex_proctitle(hex_val), "cat /etc/shadow")
        # Plain text remains untouched
        self.assertEqual(decode_hex_proctitle("/sbin/useradd -u 1003 bob"), "/sbin/useradd -u 1003 bob")
        # Short hex-looking word not mangled
        self.assertEqual(decode_hex_proctitle("deadbeef"), "deadbeef")

    def test_parse_auditd_proctitle_plain_and_hex(self):
        plain = "type=PROCTITLE msg=audit(02/20/2025 10:00:25.194:44535) : proctitle=/sbin/useradd -s /bin/bash -u 1003 bob"
        rec = parse_auditd_line(plain)
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["_product"], "linux")
        self.assertEqual(rec["_service"], "auditd")
        self.assertEqual(rec["type"], "PROCTITLE")
        self.assertEqual(rec["Image"], "/sbin/useradd")
        self.assertIn("bob", rec["CommandLine"])
        self.assertTrue(rec["UtcTime"].startswith("2025-02-20T10:00:25"))

        hex_pt = b"chmod\x00+s\x00/bin/bash".hex()
        rec2 = parse_auditd_line(f"type=PROCTITLE msg=audit(1700000000.123:9): proctitle={hex_pt}")
        assert rec2 is not None
        self.assertEqual(rec2["CommandLine"], "chmod +s /bin/bash")
        self.assertEqual(rec2["Image"], "chmod")

    def test_parse_auditd_execve_and_cwd_path_correlation(self):
        ex = parse_auditd_line("type=EXECVE msg=audit(02/20/2025 10:25:25.761:92634) : argc=3 a0=base64 a1=-d a2=enc.txt")
        assert ex is not None
        self.assertEqual(ex["CommandLine"], "base64 -d enc.txt")
        self.assertEqual(ex["Image"], "base64")
        self.assertEqual(ex["a0"], "base64")

        corr = AuditdCorrelator()
        cwd_rec = corr.enrich(parse_auditd_line("type=CWD msg=audit(11/24/2025 14:24:59.623:327599) : cwd=/etc"))  # type: ignore
        path_rec = corr.enrich(parse_auditd_line("type=PATH msg=audit(11/24/2025 14:24:59.623:327599) : item=1 name=ld.so.preload nametype=DELETE"))  # type: ignore
        self.assertEqual(cwd_rec["cwd"], "/etc")
        self.assertEqual(path_rec["name"], "/etc/ld.so.preload")
        self.assertEqual(path_rec["TargetFilename"], "/etc/ld.so.preload")

    def test_parse_sysmon_linux_xml(self):
        xml = (
            '<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>'
            '<EventID>1</EventID><TimeCreated SystemTime="2022-04-04T14:00:55.931072000Z"/>'
            '<Channel>Linux-Sysmon/Operational</Channel><Computer>ubuntu-web-01</Computer></System>'
            '<EventData><Data Name="Image">/usr/bin/cat</Data>'
            '<Data Name="CommandLine">cat /etc/sudoers</Data>'
            '<Data Name="ParentImage">/bin/bash</Data>'
            '<Data Name="User">root</Data></EventData></Event>'
        )
        rec = parse_sysmon_xml_line(xml)
        assert rec is not None
        self.assertEqual(rec["_product"], "linux")
        self.assertEqual(rec["EventID"], "1")
        self.assertEqual(rec["Computer"], "ubuntu-web-01")
        self.assertEqual(rec["Image"], "/usr/bin/cat")
        self.assertEqual(rec["CommandLine"], "cat /etc/sudoers")
        buckets, subkey = dispatch_buckets(rec)
        self.assertIn(("linux", "cat:process_creation"), buckets)
        self.assertEqual(subkey, "1")

    def test_normalize_ecs_and_zeek(self):
        ecs = {
            "winlog": {
                "event_id": 1,
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "computer_name": "WIN-APT3-01",
                "event_data": {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
            }
        }
        ne = normalize_json_event(ecs)
        self.assertEqual(ne["_product"], "windows")
        self.assertEqual(ne["Computer"], "WIN-APT3-01")
        self.assertEqual(ne["Image"], "C:\\Windows\\System32\\cmd.exe")
        buckets, _ = dispatch_buckets(ne)
        self.assertIn(("windows", "cat:process_creation"), buckets)

        zeek = {"uid": "C123", "id.orig_h": "10.0.0.5", "host": "evil.xyz", "uri": "/a.exe"}
        nz = normalize_json_event(zeek, member_name="apt29_day1_zeek_http.log")
        self.assertEqual(nz["_product"], "zeek")
        self.assertEqual(nz["_service"], "http")
        self.assertEqual(dispatch_buckets(nz)[0], [("zeek", "svc:http")])


class TestSigmaEngine(unittest.TestCase):
    def test_linux_process_creation_and_isolation_from_windows(self):
        eng = SigmaEngine()
        rule_yaml = """
title: Access of Sudoers File Content
id: 0f79c4d2-4e1f-4683-9c36-b5469a665e06
status: test
level: medium
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith:
            - '/cat'
            - '/less'
        CommandLine|contains: ' /etc/sudoers'
    condition: selection
tags:
    - attack.discovery
    - attack.t1592.004
"""
        self.assertIsNotNone(eng.add_yaml(rule_yaml))

        linux_ev = {
            "_product": "linux",
            "_service": "sysmon",
            "EventID": "1",
            "Image": "/usr/bin/cat",
            "CommandLine": "cat /etc/sudoers",
        }
        hits = eng.match_event(linux_ev)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].techniques, ("T1592.004",))

        # Windows event must NOT trigger Linux rule
        win_ev = dict(linux_ev, _product="windows", Channel="Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(eng.match_event(win_ev), [])

    def test_auditd_rule_and_one_of_pattern(self):
        eng = SigmaEngine()
        rule_yaml = """
title: Suspicious Auditd Commands
id: auditd-test-1
level: high
logsource:
    product: linux
    service: auditd
detection:
    cmd1:
        type: EXECVE
        a0: chmod
        a1: 'u+s'
    cmd2:
        type: PATH
        name|endswith: '/ld.so.preload'
    condition: 1 of cmd*
"""
        self.assertIsNotNone(eng.add_yaml(rule_yaml))
        ev1 = parse_auditd_line("type=EXECVE msg=audit(1700000000.0:1): argc=3 a0=chmod a1=u+s a2=/bin/bash")
        assert ev1 is not None
        self.assertEqual(len(eng.match_event(ev1)), 1)

        corr = AuditdCorrelator()
        corr.enrich(parse_auditd_line("type=CWD msg=audit(1700000000.0:2): cwd=/etc"))  # type: ignore
        ev2 = corr.enrich(parse_auditd_line("type=PATH msg=audit(1700000000.0:2): name=ld.so.preload"))  # type: ignore
        self.assertEqual(len(eng.match_event(ev2)), 1)

    def test_windash_all_and_not_filter(self):
        eng = SigmaEngine()
        rule_yaml = """
title: Windash All Test
id: windash-1
level: high
logsource:
    product: windows
    category: process_creation
detection:
    sel:
        Image|endswith: '\\psexec.exe'
        CommandLine|contains|windash|all:
            - ' -accepteula'
            - ' -s'
    filter:
        User: 'NT AUTHORITY\\LOCAL SERVICE'
    condition: sel and not filter
"""
        self.assertIsNotNone(eng.add_yaml(rule_yaml))
        ev = {
            "_product": "windows",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": "1",
            "Image": "C:\\Tools\\PsExec.exe",
            "CommandLine": "psexec.exe /accepteula -s cmd.exe",
            "User": "CORP\\alice",
        }
        self.assertEqual(len(eng.match_event(ev)), 1)

        ev_filtered = dict(ev, User="NT AUTHORITY\\LOCAL SERVICE")
        self.assertEqual(len(eng.match_event(ev_filtered)), 0)

    def test_base64offset_cidr_and_skips_fieldref(self):
        eng = SigmaEngine()
        b64_rule = """
title: CIDR and Base64Offset
id: cidr-1
level: medium
logsource:
    product: windows
    category: network_connection
detection:
    sel:
        DestinationIp|cidr: '198.51.100.0/24'
    condition: sel
"""
        self.assertIsNotNone(eng.add_yaml(b64_rule))
        self.assertEqual(
            len(eng.match_event({"_product": "windows", "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "3", "DestinationIp": "198.51.100.42"})),
            1,
        )
        self.assertEqual(
            len(eng.match_event({"_product": "windows", "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "3", "DestinationIp": "10.0.0.1"})),
            0,
        )

        bad_rule = """
title: Unsupported Fieldref
id: bad-1
level: low
logsource:
    product: windows
    category: process_creation
detection:
    sel:
        Image|fieldref: ParentImage
    condition: sel
"""
        self.assertIsNone(eng.add_yaml(bad_rule))
        self.assertEqual(eng.skipped_reasons["unsupported_modifier"], 1)


if __name__ == "__main__":
    unittest.main()
