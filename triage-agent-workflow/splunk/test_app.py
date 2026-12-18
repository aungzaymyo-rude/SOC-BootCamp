import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import app as splunk_app


class SplunkLightTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path_patch = patch.object(
            splunk_app, "DB_PATH", Path(self.temp_dir.name) / "splunk_events.db"
        )
        self.sigma_patch = patch.object(splunk_app, "ENABLE_SIGMA_PACK", False)
        self.db_path_patch.start()
        self.sigma_patch.start()
        splunk_app._SIGMA_LOADED = False
        splunk_app._SIGMA_ENGINE = None
        splunk_app._SIGMA_BY_NAME = {}
        self.client_context = TestClient(splunk_app.app)
        self.client = self.client_context.__enter__()

    def tearDown(self):
        self.client_context.__exit__(None, None, None)
        self.sigma_patch.stop()
        self.db_path_patch.stop()
        self.temp_dir.cleanup()

    def test_soc_console_renders_search_and_detection_views(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn('id="eventCount"', response.text)
        self.assertIn('id="filters"', response.text)
        self.assertIn('id="events"', response.text)
        self.assertIn('id="alerts"', response.text)
        self.assertIn('id="rules"', response.text)

    def test_seed_data_and_process_host_search(self):
        response = self.client.get(
            "/api/events/search",
            params={"host": "win-3459", "process_name": "svchost.exe"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["events"][0]["parent_process"], "winword.exe")
        self.assertIn("Uncommon Parent-Child Process Relationship", [
            item["rule_name"] for item in self.client.get("/api/alerts").json()["alerts"]
        ])

    def test_hec_detects_unusual_sender_tld(self):
        response = self.client.post(
            "/services/collector/event",
            json={
                "time": 1765872000,
                "host": "mail-01",
                "source": "mail",
                "sourcetype": "email",
                "event": {
                    "datasource": "email",
                    "direction": "inbound",
                    "sender": "invoice@sender.qxyz",
                    "has_link": True,
                },
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["alerts"][0]["rule_name"], "External Sender + Unusual TLD")

    def test_approved_tuning_updates_rule_and_is_audited(self):
        alerts = self.client.get("/api/alerts").json()["alerts"]
        process_alert = next(alert for alert in alerts if alert["rule_name"] == splunk_app.PROCESS_RULE)
        response = self.client.post(
            f"/api/rules/{splunk_app.PROCESS_RULE}/tune",
            json={
                "decision": "approved_all",
                "case_id": "CASE-TEST",
                "reviewer": "Analyst",
                "proposed_condition": 'NOT (process.name="svchost.exe" AND process.command_line="*-k wsappx*")',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["changed"])
        rules = {rule["name"]: rule for rule in self.client.get("/api/rules").json()["rules"]}
        self.assertEqual(
            rules[splunk_app.PROCESS_RULE]["tuning"]["exclusions"][0]["command_line_contains"],
            "-k wsappx",
        )
        closed = self.client.post(
            f"/api/alerts/{process_alert['alert_id']}/close",
            json={"decision": "approved_all", "status": "CLOSED_BENIGN_FP", "case_id": "CASE-TEST"},
        )
        self.assertEqual(closed.json()["status"], "CLOSED_BENIGN_FP")
        self.assertGreaterEqual(len(self.client.get("/api/audit").json()["audit"]), 2)

    def test_verdict_only_does_not_change_rule(self):
        response = self.client.post(
            f"/api/rules/{splunk_app.PROCESS_RULE}/tune",
            json={"decision": "approved_verdict_only", "proposed_condition": "-k wsappx"},
        )
        self.assertEqual(response.json()["status"], "SKIPPED_VERDICT_ONLY")
        rules = {rule["name"]: rule for rule in self.client.get("/api/rules").json()["rules"]}
        self.assertEqual(rules[splunk_app.PROCESS_RULE]["tuning"]["exclusions"], [])

    def test_hec_token_is_enforced_when_configured(self):
        with patch.dict("os.environ", {"SPLUNK_HEC_TOKEN": "test-token"}):
            missing = self.client.post(
                "/services/collector/raw?host=win-1",
                content="event",
            )
            accepted = self.client.post(
                "/services/collector/raw?host=win-1",
                content="event",
                headers={"Authorization": "Splunk test-token"},
            )
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(accepted.status_code, 200)


    def test_upload_dataset_accepts_array_and_ndjson(self):
        array_payload = [
            {
                "datasource": "email",
                "direction": "inbound",
                "sender": "promo@weird.xyz",
                "subject": "Hello",
                "has_link": False,
            },
            {
                "datasource": "sysmon",
                "EventCode": 1,
                "host": {"name": "win-99"},
                "process": {"name": "notepad.exe", "parent": {"name": "explorer.exe"}},
            },
        ]
        res = self.client.post("/api/events/upload", json=array_payload)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["events_ingested"], 2)
        self.assertEqual(res.json()["alerts_created"], 1)

        ndjson = "\n".join([
            json.dumps({"host": "mail-2", "sourcetype": "email", "event": {"datasource": "email", "sender": "x@bad.top", "direction": "inbound"}}),
            json.dumps({"host": "mail-2", "sourcetype": "email", "event": {"datasource": "email", "sender": "ok@example.com", "direction": "inbound"}}),
        ])
        res2 = self.client.post("/api/events/upload", content=ndjson, headers={"Content-Type": "application/x-ndjson"})
        self.assertEqual(res2.status_code, 200)
        self.assertEqual(res2.json()["events_ingested"], 2)
        self.assertEqual(res2.json()["alerts_created"], 1)

    def test_forward_open_alerts_marks_forwarded(self):
        class FakeResp:
            status_code = 202
            def raise_for_status(self): pass
            def json(self): return {"case_id": "CASE-FWD-1", "pipeline_status": "QUEUED"}

        with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=FakeResp()) as mock_post:
            res = self.client.post("/api/forward-open-alerts")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["forwarded_count"], 2)
        self.assertTrue(all(call.args[0].endswith("/triage/enqueue") for call in mock_post.call_args_list))
        alerts = self.client.get("/api/alerts").json()["alerts"]
        self.assertTrue(all(a["forward_status"] == "FORWARDED" and a["triage_case_id"] == "CASE-FWD-1" for a in alerts))

    def test_upload_otrf_sysmon_eventid_schema_triggers_detection(self):
        otrf_event = {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "SourceName": "Microsoft-Windows-Sysmon",
            "Hostname": "WORKSTATION5.theshire.local",
            "EventTime": "2026-12-17T08:00:00Z",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "CommandLine": "powershell.exe -NoP -W Hidden -Enc SQBFAFgA",
        }
        res = self.client.post("/api/events/upload", json=[otrf_event])
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["events_ingested"], 1)
        rule_names = {a["rule_name"] for a in res.json()["alerts"]}
        self.assertIn(splunk_app.PROCESS_RULE, rule_names)
        self.assertIn(splunk_app.ENCODED_PS_RULE, rule_names)

    def test_rules_metadata_toggle_reset_and_audit_filter(self):
        # Tune email rule
        tune = self.client.post(
            f"/api/rules/{splunk_app.EMAIL_RULE}/tune",
            json={
                "decision": "approved_all",
                "case_id": "CASE-RULE-99",
                "reviewer": "Tier 2",
                "proposed_condition": "Require has_link OR spf_dmarc_fail",
            },
        )
        self.assertEqual(tune.status_code, 200)
        rules = {r["name"]: r for r in self.client.get("/api/rules").json()["rules"]}
        email_rule = rules[splunk_app.EMAIL_RULE]
        self.assertEqual(email_rule["rule_id"], "SOC-RULE-001")
        self.assertEqual(email_rule["severity"], "MEDIUM")
        self.assertIn("T1566", email_rule["mitre_technique"])
        self.assertIn("HITL-approved tuning", email_rule["spl"])
        self.assertIn("selection_tuned_signals", email_rule["sigma_yaml"])
        self.assertTrue(email_rule["is_tuned"])
        self.assertEqual(email_rule["last_tuned_by"], "Tier 2")
        self.assertEqual(email_rule["last_case_id"], "CASE-RULE-99")

        # Audit filter=rules includes previous_tuning
        audit = self.client.get("/api/audit?category=rules").json()["audit"]
        self.assertTrue(any(a["action"] == "rule_tuned" and "previous_tuning" in a["details"] for a in audit))

        # Toggle disabled then re-enabled
        t1 = self.client.post(f"/api/rules/{splunk_app.EMAIL_RULE}/toggle")
        self.assertFalse(t1.json()["enabled"])
        t2 = self.client.post(f"/api/rules/{splunk_app.EMAIL_RULE}/toggle")
        self.assertTrue(t2.json()["enabled"])

        # Reset tuning
        reset = self.client.post(f"/api/rules/{splunk_app.EMAIL_RULE}/reset-tuning")
        self.assertEqual(reset.json()["status"], "RESET")
        after = {r["name"]: r for r in self.client.get("/api/rules").json()["rules"]}[splunk_app.EMAIL_RULE]
        self.assertFalse(after["is_tuned"])
        self.assertEqual(after["proposed_condition"], "")

    def test_metrics_and_prevalence_endpoints(self):
        # Close 1 alert as ESCALATED and 1 as CLOSED_BENIGN_FP
        alerts = self.client.get("/api/alerts").json()["alerts"]
        self.client.post(f"/api/alerts/{alerts[0]['alert_id']}/close", json={"decision": "approved_all", "status": "ESCALATED"})
        self.client.post(f"/api/alerts/{alerts[1]['alert_id']}/close", json={"decision": "approved_all", "status": "CLOSED_BENIGN_FP"})

        m = self.client.get("/api/metrics?since_hours=168")
        self.assertEqual(m.status_code, 200)
        summary = m.json()["summary"]
        self.assertEqual(summary["total_alerts"], 2)
        self.assertEqual(summary["escalated_tp"], 1)
        self.assertEqual(summary["benign_fp"], 1)
        self.assertEqual(summary["precision_pct"], 50.0)
        self.assertEqual(summary["fp_rate_pct"], 50.0)
        self.assertIsNotNone(summary["mttd_seconds"])
        self.assertIsNotNone(summary["mttr_seconds"])
        self.assertEqual(len(m.json()["by_rule"]), 10)

        prev = self.client.get("/api/events/prevalence", params={"process_name": "svchost.exe", "parent_process": "winword.exe", "host": "win-3459"})
        self.assertEqual(prev.status_code, 200)
        self.assertEqual(prev.json()["total_matches"], 1)
        self.assertEqual(prev.json()["rarity"], "RARE_FIRST_SEEN")

    def test_ten_rules_no_svchost_fp_wec_host_dedup_and_generic_tuning(self):
        rules = self.client.get("/api/rules").json()["rules"]
        self.assertEqual(len(rules), 10)

        # 1. Non-EventID-1 svchost.exe must NOT trigger PROCESS_RULE
        fp = self.client.post("/api/events/upload", json=[{
            "EventID": 12, "Channel": "Microsoft-Windows-Sysmon/Operational",
            "host": "wec.internal.cloudapp.net", "Hostname": "WKST-9.corp.local",
            "Image": r"C:\Windows\System32\svchost.exe",
        }])
        self.assertEqual(fp.json()["alerts_created"], 0)
        # WEC host must resolve to Hostname
        found = self.client.get("/api/events/search", params={"host": "WKST-9.corp.local"}).json()
        self.assertEqual(found["total"], 1)

        # 2. Simultaneous EventID 1 + 4688 deduplicated to 1 alert per rule
        ts = "2026-12-17T12:00:00Z"
        cmd = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoACcAaABpACcAKQA="
        dup = self.client.post("/api/events/upload", json=[
            {"EventID": 1, "EventTime": ts, "Hostname": "WKST-9.corp.local", "Image": r"C:\Windows\System32\powershell.exe", "ParentImage": r"C:\Windows\explorer.exe", "CommandLine": cmd},
            {"EventID": 4688, "EventTime": ts, "Hostname": "WKST-9.corp.local", "NewProcessName": r"C:\Windows\System32\powershell.exe", "ParentProcessName": r"C:\Windows\explorer.exe", "ProcessCommandLine": cmd},
        ])
        self.assertEqual(dup.json()["alerts_created"], 1)
        self.assertEqual(dup.json()["alerts"][0]["rule_name"], splunk_app.ENCODED_PS_RULE)

        # 3. Generic tuning applies to LSASS_ACCESS_RULE (not just the original 2 rules)
        lsass_ev = {
            "EventID": 10, "Hostname": "WKST-9.corp.local",
            "SourceImage": r"C:\Tools\procexp.exe", "TargetImage": r"C:\Windows\System32\lsass.exe",
            "GrantedAccess": "0x1010",
        }
        hit = self.client.post("/api/events/upload", json=[lsass_ev]).json()
        self.assertEqual(hit["alerts_created"], 1)
        self.assertEqual(hit["alerts"][0]["rule_name"], splunk_app.LSASS_ACCESS_RULE)

        tune = self.client.post(
            f"/api/rules/{splunk_app.LSASS_ACCESS_RULE}/tune",
            json={"decision": "approved_all", "proposed_condition": 'NOT source_image="procexp.exe"'},
        ).json()
        self.assertTrue(tune["changed"])
        after = self.client.post("/api/events/upload", json=[lsass_ev]).json()
        self.assertEqual(after["alerts_created"], 0)


class SigmaPackIntegrationTests(unittest.TestCase):
    def test_sigma_pack_linux_gz_upload_detail_and_toggle(self):
        mini_rule = {
            "rule_id": "test-ld-preload-001",
            "title": "Test LD Preload Sigma",
            "level": "high",
            "product": "linux",
            "service": "auditd",
            "tactic": "Persistence",
            "techniques": ["T1574.006"],
            "description": "Detects ld.so.preload access",
            "raw_yaml": (
                "title: Test LD Preload Sigma\n"
                "id: test-ld-preload-001\n"
                "level: high\n"
                "logsource:\n  product: linux\n  service: auditd\n"
                "detection:\n  sel:\n    type: PATH\n    name|endswith: /ld.so.preload\n"
                "  condition: sel\n"
                "tags:\n  - attack.t1574.006\n"
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            pack = Path(td) / "mini.jsonl"
            pack.write_text(json.dumps(mini_rule) + "\n", encoding="utf-8")
            with patch.object(splunk_app, "DB_PATH", Path(td) / "ev.db"), \
                 patch.object(splunk_app, "SIGMA_PACK_PATH", pack), \
                 patch.object(splunk_app, "ENABLE_SIGMA_PACK", True):
                splunk_app._SIGMA_LOADED = False
                with TestClient(splunk_app.app) as client:
                    rules_resp = client.get("/api/rules").json()
                    self.assertEqual(rules_resp["core_count"], 10)
                    self.assertEqual(rules_resp["sigma_count"], 1)

                    detail = client.get("/api/rules/Test LD Preload Sigma").json()
                    self.assertIn("ld.so.preload", detail["sigma_yaml"])

                    audit_blob = (
                        "type=CWD msg=audit(11/24/2025 14:24:59.623:10) : cwd=/etc\n"
                        "type=PATH msg=audit(11/24/2025 14:24:59.623:10) : item=1 name=ld.so.preload\n"
                    ).encode("utf-8")
                    res = client.post("/api/events/upload", content=gzip.compress(audit_blob))
                    self.assertEqual(res.status_code, 200)
                    body = res.json()
                    self.assertEqual(body["events_ingested"], 2)
                    self.assertEqual(body["alerts_created"], 1)
                    self.assertEqual(body["alerts"][0]["rule_name"], "Test LD Preload Sigma")

                    norm = splunk_app._normalize_alert(
                        "a1", "Test LD Preload Sigma", {"_os": "linux", "_service": "auditd", "name": "/etc/ld.so.preload"}, "2026-01-01T00:00:00Z"
                    )
                    self.assertEqual(norm["datasource"], "auditd")

                    tog = client.post("/api/rules/Test LD Preload Sigma/toggle").json()
                    self.assertFalse(tog["enabled"])
                    res2 = client.post("/api/events/upload", content=audit_blob).json()
                    self.assertEqual(res2["alerts_created"], 0)

    def test_n3_dry_run_blocks_tp_blinding_unless_forced(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.object(splunk_app, "DB_PATH", Path(td) / "ev.db"), \
                 patch.object(splunk_app, "ENABLE_SIGMA_PACK", False):
                splunk_app._SIGMA_LOADED = False
                with TestClient(splunk_app.app) as client:
                    ev = {
                        "EventID": 1, "Hostname": "WKST-1",
                        "Image": r"C:\Windows\System32\powershell.exe",
                        "ParentImage": r"C:\Program Files\Microsoft Office\outlook.exe",
                        "CommandLine": "powershell.exe -enc SQBFAFgAIAAoACcAaABpACcAKQA=",
                    }
                    up = client.post("/api/events/upload", json=[ev]).json()
                    alert_id = [a["alert_id"] for a in up["alerts"] if a["rule_name"] == splunk_app.PROCESS_RULE][0]
                    # Mark as ESCALATED (confirmed TP)
                    cl = client.post(f"/api/alerts/{alert_id}/close", json={"decision": "approved_all", "status": "ESCALATED"})
                    self.assertEqual(cl.status_code, 200)

                    dr = client.post(
                        f"/api/rules/{splunk_app.PROCESS_RULE}/dry-run",
                        json={"proposed_condition": 'NOT process_name="powershell.exe"'},
                    ).json()
                    self.assertFalse(dr["safe"])
                    self.assertEqual(dr["tp_blinded"], 1)

                    blocked = client.post(
                        f"/api/rules/{splunk_app.PROCESS_RULE}/tune",
                        json={"decision": "approved_all", "proposed_condition": 'NOT process_name="powershell.exe"'},
                    )
                    self.assertEqual(blocked.status_code, 409)

                    forced = client.post(
                        f"/api/rules/{splunk_app.PROCESS_RULE}/tune",
                        json={"decision": "approved_all", "proposed_condition": 'NOT process_name="powershell.exe"', "force_override": True},
                    )
                    self.assertEqual(forced.status_code, 200)
                    self.assertTrue(forced.json()["changed"])


if __name__ == "__main__":
    unittest.main()
