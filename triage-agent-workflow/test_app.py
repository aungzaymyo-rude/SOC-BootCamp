import unittest
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app import CASES_DB, app


class HumanReviewTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.case_id = "CASE-TEST-REVIEW"
        CASES_DB[self.case_id] = {
            "case_id": self.case_id,
            "hitl_status": "PENDING_HUMAN_REVIEW",
            "structured_result": {"rule_tuning": {"proposed_condition": "initial"}},
            "trace": [],
        }

    def tearDown(self):
        CASES_DB.pop(self.case_id, None)

    def test_analyst_console_serves_case_queue(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("SOC Alert Triage", response.text)
        self.assertIn('id="caseSearch"', response.text)
        self.assertIn('id="pendingCases"', response.text)
        self.assertIn('id="configurationView"', response.text)
        self.assertIn("SIEM write-back:", response.text)

    def test_health_reports_unconfigured_connectors(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        connector_status = {item["id"]: item["status"] for item in response.json()["connectors"]}
        self.assertEqual(connector_status["siem_search"], "NOT_CONFIGURED")
        self.assertEqual(connector_status["siem_writeback"], "NOT_CONFIGURED")

    def test_rejects_unknown_decision(self):
        response = self.client.post(
            f"/cases/{self.case_id}/review",
            json={"decision": "approve_everything"},
        )

        self.assertEqual(response.status_code, 422)
        self.assertEqual(CASES_DB[self.case_id]["hitl_status"], "PENDING_HUMAN_REVIEW")

    def test_review_is_recorded_once(self):
        response = self.client.post(
            f"/cases/{self.case_id}/review",
            json={"decision": "approved_verdict_only", "analyst_notes": "Verified"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["hitl_status"], "APPROVED_VERDICT_REJECTED_TUNING")
        self.assertEqual(response.json()["writeback"]["status"], "NOT_CONFIGURED")
        self.assertEqual(len(CASES_DB[self.case_id]["trace"]), 2)
        self.assertEqual(CASES_DB[self.case_id]["trace"][-1]["status"], "not_configured")

        duplicate = self.client.post(
            f"/cases/{self.case_id}/review",
            json={"decision": "escalated_override"},
        )
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(len(CASES_DB[self.case_id]["trace"]), 2)

    def test_siem_context_is_traced_before_llm_and_included_in_case(self):
        context = {
            "status": "ok",
            "query": {"host": "win-3459", "process_name": "svchost.exe"},
            "events": [{"host": "win-3459", "process_name": "svchost.exe"}],
            "active_rules": [{"name": "Uncommon Parent-Child Process Relationship"}],
        }
        with patch("app.query_splunk_context", new_callable=AsyncMock, return_value=context), patch(
            "app.LLM_CONFIGURED", False
        ):
            response = self.client.post(
                "/triage",
                json={
                    "datasource": "sysmon",
                    "rule_name": "Uncommon Parent-Child Process Relationship",
                    "details": {
                        "host.name": "win-3459",
                        "process.name": "svchost.exe",
                        "process.parent.name": "services.exe",
                        "process.command_line": "svchost.exe -k wsappx -p",
                    },
                },
            )
        self.assertEqual(response.status_code, 200)
        case = response.json()
        names = [item["agent"] for item in case["trace"]]
        self.assertLess(names.index("2.1 Host & Process SIEM Investigation"), names.index("4. OpenAI-compatible LLM Agent"))
        self.assertEqual(case["siem_context"]["events"][0]["host"], "win-3459")
        self.assertEqual(case["trace"][1]["output"]["siem_context"]["status"], "ok")

    def test_approved_all_posts_rule_tuning_and_audits_response(self):
        case = CASES_DB[self.case_id]
        case["rule_name"] = "Uncommon Parent-Child Process Relationship"
        case["structured_result"]["rule_tuning"] = {
            "target_rule": "Uncommon Parent-Child Process Relationship",
            "tuning_needed": True,
            "proposed_condition": 'NOT (process.name="svchost.exe" AND process.command_line="*-k wsappx*")',
        }
        case["alert"] = {"details": {"alert_id": "alert-123"}}
        with patch("app.SPLUNK_BASE_URL", "http://splunk-light:8089"), patch(
            "app.splunk_post", return_value={"status": "UPDATED"}
        ) as splunk_post:
            response = self.client.post(
                f"/cases/{self.case_id}/review",
                json={"decision": "approved_all", "reviewer": "Tier 2"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(splunk_post.call_count, 2)
        self.assertIn("/api/rules/Uncommon%20Parent-Child%20Process%20Relationship/tune", splunk_post.call_args_list[0].args[0])
        self.assertEqual(response.json()["writeback"]["status"], "COMPLETED")
        self.assertEqual(CASES_DB[self.case_id]["audit_log"][0]["writeback"]["status"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
