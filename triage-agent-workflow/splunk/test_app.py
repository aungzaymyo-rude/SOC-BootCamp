import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import app as splunk_app


class SplunkLightTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path_patch = patch.object(
            splunk_app, "DB_PATH", Path(self.temp_dir.name) / "splunk_events.db"
        )
        self.db_path_patch.start()
        self.client_context = TestClient(splunk_app.app)
        self.client = self.client_context.__enter__()

    def tearDown(self):
        self.client_context.__exit__(None, None, None)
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


if __name__ == "__main__":
    unittest.main()
