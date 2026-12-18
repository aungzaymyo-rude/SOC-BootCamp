import json
import stat
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import app as triage_app
from app import AlertPayload, CASES_DB, _phishtool_payload, app


class HumanReviewTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.case_id = "CASE-TEST-REVIEW"
        CASES_DB[self.case_id] = {
            "case_id": self.case_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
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
        self.assertIn('id="queuedCases"', response.text)
        self.assertIn('id="processingCases"', response.text)
        self.assertIn('id="pendingCases"', response.text)
        self.assertIn('id="configurationView"', response.text)
        self.assertIn("SIEM write-back:", response.text)
        self.assertIn('id="healthStatus"', response.text)
        self.assertIn('SIEM ${siemStatus.replaceAll', response.text)
        self.assertIn('id="openRouterApiKeyInput"', response.text)
        self.assertIn('id="llmModelsInput"', response.text)
        self.assertIn('id="saveLlmConfigButton"', response.text)
        self.assertIn('fetch("/api/config/llm"', response.text)
        self.assertNotIn('id="alertInput"', response.text)
        self.assertNotIn('submitAlert()', response.text)

    def test_openrouter_config_requires_token_and_persists_free_model_pool(self):
        names = (
            "OPENROUTER_API_KEY",
            "OPENROUTER_BASE_URL",
            "EXPLICIT_LLM_BASE_URL",
            "LLM_CONFIGURED",
            "ENDPOINT_HOST",
            "CUSTOM_LLM_ENDPOINT",
            "ENV_MODELS",
            "SELECTED_LLM_MODEL",
            "CANDIDATE_MODELS",
            "FREE_MODELS_ONLY",
            "AUTO_FALLBACK_FREE",
            "SKIPPED_CONFIG_MODELS",
        )
        previous = {name: getattr(triage_app, name) for name in names}

        def restore_settings():
            for name, value in previous.items():
                setattr(triage_app, name, value)

        self.addCleanup(restore_settings)
        with TemporaryDirectory() as directory:
            config_path = Path(directory) / "openrouter.json"
            verify_result = {
                "available_models": ["langchain/raven-1:free", "google/gemma-4-31b-it:free"],
                "unavailable_models": ["nvidia/nemotron-3.5-decision-8b:free"],
                "live_catalog_count": 300,
                "live_free_count": 25,
            }
            with patch("app.OPENROUTER_CONFIG_PATH", str(config_path)), patch(
                "app.TRIAGE_CONFIG_TOKEN", "config-secret"
            ), patch(
                "app.verify_openrouter_settings", new_callable=AsyncMock, return_value=verify_result
            ) as verify:
                payload = {
                    "api_key": "test-openrouter-key",
                    "models_text": (
                        "langchain/raven-1:free nvidia/nemotron-3.5-decision-8b:free "
                        "nvidia/nemotron-3.5-embed-1b:free openai/gpt-4o-mini "
                        "google/gemma-4-31b-it:free"
                    ),
                    "free_only": True,
                    "auto_fallback_free": True,
                }
                unauthorized = self.client.post("/api/config/llm", json=payload)
                saved = self.client.post(
                    "/api/config/llm",
                    json=payload,
                    headers={"Authorization": "Bearer config-secret"},
                )
                status = self.client.get("/api/config/llm").json()

                expected_chat = [
                    "langchain/raven-1:free",
                    "nvidia/nemotron-3.5-decision-8b:free",
                    "google/gemma-4-31b-it:free",
                ]
                self.assertEqual(unauthorized.status_code, 401)
                self.assertEqual(saved.status_code, 200)
                body = saved.json()
                self.assertEqual(body["models"], expected_chat)
                self.assertEqual(body["skipped_embed_models"], ["nvidia/nemotron-3.5-embed-1b:free"])
                self.assertEqual(body["skipped_non_free_models"], ["openai/gpt-4o-mini"])
                self.assertEqual(triage_app.OPENROUTER_API_KEY, "test-openrouter-key")
                self.assertEqual(triage_app.CANDIDATE_MODELS, expected_chat)
                self.assertTrue(status["api_key_configured"])
                self.assertNotIn("api_key", status)
                verify.assert_awaited_once_with("test-openrouter-key", expected_chat)
                persisted = json.loads(config_path.read_text())
                self.assertEqual(persisted["api_key"], "test-openrouter-key")
                self.assertEqual(persisted["models"], expected_chat)
                self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)

                # Updating model list without re-entering API key reuses saved key
                updated = self.client.post(
                    "/api/config/llm",
                    json={"models_text": "google/gemma-4-31b-it:free", "free_only": True},
                    headers={"Authorization": "Bearer config-secret"},
                )
                self.assertEqual(updated.status_code, 200)
                self.assertEqual(triage_app.CANDIDATE_MODELS, ["google/gemma-4-31b-it:free"])

    def test_openrouter_config_does_not_save_unverified_credentials(self):
        with patch("app.TRIAGE_CONFIG_TOKEN", ""), patch(
            "app.verify_openrouter_settings",
            new_callable=AsyncMock,
            side_effect=triage_app.HTTPException(status_code=422, detail="Invalid OpenRouter key"),
        ), patch("app._persist_openrouter_settings") as persist:
            response = self.client.post(
                "/api/config/llm",
                json={"api_key": "invalid-key", "model": "google/gemma-4-31b-it:free"},
            )

        self.assertEqual(response.status_code, 422)
        persist.assert_not_called()

    def test_openrouter_config_rejects_only_embedding_models(self):
        with patch("app.TRIAGE_CONFIG_TOKEN", ""):
            response = self.client.post(
                "/api/config/llm",
                json={
                    "api_key": "test-key",
                    "models_text": "nvidia/nemotron-3.5-embed-1b:free nvidia/nemotron-3.5-embed-8b:free",
                    "free_only": True,
                },
            )
        self.assertEqual(response.status_code, 422)
        self.assertIn("embedding", response.json()["detail"].lower())

    def test_enqueue_deduplicates_by_alert_id_and_processes_async(self):
        alert_id = "alert-async-dedup-1"
        triage_app.ALERT_INDEX.pop(alert_id, None)
        with patch("app.query_splunk_context", new_callable=AsyncMock, return_value={
            "status": "ok", "query": {}, "events": [], "active_rules": [],
        }), patch("app.query_phishtool", new_callable=AsyncMock, return_value={
            "status": "skipped_no_indicators", "job_id": None, "report": None,
        }), patch("app.LLM_CONFIGURED", False):
            with TestClient(app) as client:
                first = client.post(
                    "/triage/enqueue",
                    json={
                        "datasource": "sysmon",
                        "rule_name": "Test Rule",
                        "details": {"alert_id": alert_id, "host.name": "win-1"},
                    },
                )
                second = client.post(
                    "/triage/enqueue",
                    json={
                        "datasource": "sysmon",
                        "rule_name": "Test Rule",
                        "details": {"alert_id": alert_id, "host.name": "win-1"},
                    },
                )
                self.assertEqual(first.status_code, 202)
                self.assertEqual(second.status_code, 202)
                case_id = first.json()["case_id"]
                self.assertEqual(second.json()["case_id"], case_id)

                # Wait briefly for worker to finish
                import time
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    detail = client.get(f"/cases/{case_id}").json()
                    if detail["pipeline_status"] == "READY_FOR_REVIEW":
                        break
                    time.sleep(0.05)
                self.assertEqual(detail["pipeline_status"], "READY_FOR_REVIEW")
                self.assertEqual(detail["hitl_status"], "PENDING_HUMAN_REVIEW")
        CASES_DB.pop(case_id, None)
        triage_app.ALERT_INDEX.pop(alert_id, None)

    def test_llm_cooldown_switches_on_429_queue_error(self):
        triage_app.MODEL_HEALTH.clear()
        self.addCleanup(triage_app.MODEL_HEALTH.clear)

        class FakeResponse:
            def __init__(self, status_code, body, headers=None):
                self.status_code = status_code
                self._body = body
                self.text = json.dumps(body) if isinstance(body, dict) else str(body)
                self.headers = headers or {}

            def json(self):
                return self._body

        calls = []

        async def fake_post(url, headers=None, json=None):
            model = json["model"]
            calls.append(model)
            if model == "model/a:free":
                return FakeResponse(429, {"error": {"message": "Rate limit / wait queue"}}, {"retry-after": "120"})
            return FakeResponse(
                200,
                {
                    "choices": [{
                        "message": {
                            "content": '{"verdict":"Suspicious","confidence":77,"key_evidence":["e1"],"recommended_action":"check","rule_tuning":{"target_rule":"R","tuning_needed":false,"problem":"","proposed_condition":"","example_query":""}}'
                        }
                    }]
                },
            )

        with patch.object(triage_app, "LLM_CONFIGURED", True), \
             patch.object(triage_app, "OPENROUTER_API_KEY", "sk-test"), \
             patch.object(triage_app, "CANDIDATE_MODELS", ["model/a:free", "model/b:free"]), \
             patch.object(triage_app, "AUTO_FALLBACK_FREE", False), \
             patch.dict(triage_app.CATALOG_CACHE, {"status": "ok_live_catalog", "base_url": triage_app.OPENROUTER_BASE_URL, "live_ids": ["model/a:free", "model/b:free"], "fetched_at": 1e18}), \
             patch("app.query_splunk_context", new_callable=AsyncMock, return_value={"status": "ok", "query": {}, "events": [], "active_rules": []}), \
             patch("app.query_phishtool", new_callable=AsyncMock, return_value={"status": "skipped_no_indicators", "job_id": None, "report": None}), \
             patch("httpx.AsyncClient.post", side_effect=fake_post):
            res1 = self.client.post("/triage", json={"datasource": "sysmon", "rule_name": "R", "details": {"host.name": "h1"}})
            self.assertEqual(res1.status_code, 200)
            self.assertEqual(res1.json()["model_used"], "model/b:free")
            self.assertEqual(calls, ["model/a:free", "model/b:free"])

            # Next alert should skip model/a:free because it's on cooldown
            res2 = self.client.post("/triage", json={"datasource": "sysmon", "rule_name": "R", "details": {"host.name": "h2"}})
            self.assertEqual(res2.status_code, 200)
            self.assertEqual(res2.json()["model_used"], "model/b:free")
            self.assertEqual(calls, ["model/a:free", "model/b:free", "model/b:free"])
            CASES_DB.pop(res1.json()["case_id"], None)
            CASES_DB.pop(res2.json()["case_id"], None)

    def test_health_reports_unconfigured_connectors(self):
        with patch("app.LLM_CONFIGURED", False):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        connector_status = {item["id"]: item["status"] for item in response.json()["connectors"]}
        self.assertEqual(connector_status["siem_search"], "NOT_CONFIGURED")
        self.assertEqual(connector_status["siem_writeback"], "NOT_CONFIGURED")
        self.assertEqual(connector_status["phishtool_enrichment"], "NOT_CONFIGURED")
        self.assertEqual(connector_status["siem_ingestion"], "AVAILABLE")

    def test_health_reports_live_connector_probe_results(self):
        probes = [
            {"status": "CONNECTED", "details": "Health endpoint responded successfully."},
            {"status": "DISCONNECTED", "details": "Health probe failed (ConnectError)."},
        ]
        with patch("app.SPLUNK_BASE_URL", "http://splunk-light:8089"), patch(
            "app.PHISHTOOL_URL", "http://phishtool:8010"
        ), patch("app._probe_connector", new_callable=AsyncMock, side_effect=probes) as probe, patch(
            "app.LLM_CONFIGURED", False
        ):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        connector_status = {item["id"]: item for item in response.json()["connectors"]}
        self.assertEqual(connector_status["siem_search"]["status"], "CONNECTED")
        self.assertEqual(connector_status["siem_writeback"]["status"], "CONNECTED")
        self.assertEqual(connector_status["phishtool_enrichment"]["status"], "DISCONNECTED")
        self.assertIn("ConnectError", connector_status["phishtool_enrichment"]["details"])
        self.assertEqual(probe.await_count, 2)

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

    def test_phishtool_queue_result_is_included_before_llm(self):
        report = {
            "analysis": {"status": "completed"},
            "risk": {"score": 55, "severity": "SUSPICIOUS", "triggered_rules": []},
        }
        with patch("app.query_splunk_context", new_callable=AsyncMock, return_value={
            "status": "ok", "query": {"sender": "invoice@sender.invalid"},
            "events": [], "active_rules": [],
        }), patch("app.query_phishtool", new_callable=AsyncMock, return_value={
            "status": "ok", "job_id": "job-123", "report": report,
        }) as phishtool, patch("app.LLM_CONFIGURED", False):
            response = self.client.post(
                "/triage",
                json={
                    "datasource": "email",
                    "rule_name": "External Sender + Unusual TLD",
                    "details": {
                        "sender": "invoice@sender.invalid",
                        "subject": "Invoice",
                        "content": "Please review",
                        "has_link": True,
                    },
                },
            )
        self.assertEqual(response.status_code, 200)
        case = response.json()
        names = [item["agent"] for item in case["trace"]]
        self.assertLess(names.index("3. PhishTool Queue Sub-Agent"), names.index("4. OpenAI-compatible LLM Agent"))
        self.assertEqual(case["phishtool_context"]["report"], report)
        self.assertIn("Suspicious", case["structured_result"]["verdict"])
        phish_step = next(item for item in case["trace"] if item["agent"] == "3. PhishTool Queue Sub-Agent")
        self.assertEqual(phish_step["output"]["job_id"], "job-123")
        phishtool.assert_awaited_once()
        CASES_DB.pop(case["case_id"], None)

    def test_phishtool_queue_payload_uses_eml_base64_contract(self):
        payload = _phishtool_payload(AlertPayload(
            datasource="email",
            details={
                "raw_eml_base64": "RnJvbTogdGVzdEBleGFtcGxlLmludmFsaWQK",
                "email": {"sender": "test@example.invalid"},
            },
        ))
        self.assertEqual(payload, {"eml_base64": "RnJvbTogdGVzdEBleGFtcGxlLmludmFsaWQK"})

    def test_case_review_requires_configured_bearer_token(self):
        with patch("app.TRIAGE_REVIEW_TOKEN", "review-secret"):
            missing = self.client.get("/cases")
            accepted = self.client.get("/cases", headers={"Authorization": "Bearer review-secret"})
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(accepted.status_code, 200)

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

    def test_process_playbook_elevates_verdict_and_hands_iocs_to_vt(self):
        playbook = {
            "status": "ok",
            "command_analysis": {
                "risk_score": 85,
                "severity": "HIGH",
                "lolbins": ["powershell.exe"],
                "decoded_strings": [{"decoded": "IEX (DownloadString('https://drop.invalid/x.ps1'))"}],
            },
            "prevalence": {"rarity": "RARE_FIRST_SEEN", "total_matches": 1, "distinct_hosts": 1},
            "correlated_emails": {"match_count": 1, "matches": [{"sender": "bad@phish.invalid"}]},
            "extracted_network_iocs": {"urls": ["https://drop.invalid/x.ps1"], "domains": ["drop.invalid"], "ips": []},
        }
        vt_result = {
            "status": "ok",
            "checked_count": 1,
            "malicious_count": 0,
            "suspicious_count": 0,
            "lookups": [{"status": "skipped_non_routable", "ioc": "https://drop.invalid/x.ps1", "verdict": "SKIPPED"}],
        }
        with patch.object(triage_app, "TOOL_GATEWAY_URL", "http://tool-gateway:8020"), \
             patch.object(triage_app, "LLM_CONFIGURED", False), \
             patch("app.query_splunk_context", new_callable=AsyncMock, return_value={"status": "ok", "events": [], "active_rules": []}), \
             patch("app.run_process_playbook", new_callable=AsyncMock, return_value=playbook), \
             patch("app.run_custom_ioc_lookup", new_callable=AsyncMock, return_value={"status": "ok", "checked_count": 1, "hit_count": 0, "hits": [], "lookups": []}) as ioc_lk_mock, \
             patch("app.run_custom_ioc_store", new_callable=AsyncMock, return_value={"status": "ok", "stored_count": 1, "verdict": "MALICIOUS", "ttl_days": 90, "items": []}) as ioc_st_mock, \
             patch("app.run_vt_enrichment", new_callable=AsyncMock, return_value=vt_result) as vt_mock, \
             patch("app.query_phishtool", new_callable=AsyncMock) as phish_mock:
            res = self.client.post(
                "/triage",
                json={
                    "datasource": "sysmon",
                    "rule_name": "Uncommon Parent-Child Process Relationship",
                    "details": {
                        "host.name": "win-wkst-14",
                        "process.parent.name": "winword.exe",
                        "process.name": "powershell.exe",
                        "process.command_line": "powershell.exe -enc SQBFAFgA",
                    },
                },
            )
        self.assertEqual(res.status_code, 200)
        case = res.json()
        self.assertIn("True Positive", case["structured_result"]["verdict"])
        self.assertEqual(case["playbook_context"]["command_analysis"]["risk_score"], 85)
        self.assertEqual(case["phishtool_context"]["status"], "not_in_playbook")
        self.assertEqual(case["vt_context"]["checked_count"], 1)
        phish_mock.assert_not_awaited()
        vt_mock.assert_awaited_once()
        ioc_lk_mock.assert_awaited_once()
        ioc_st_mock.assert_awaited_once()
        self.assertIn("https://drop.invalid/x.ps1", vt_mock.call_args.kwargs["extra_iocs"]["urls"])
        CASES_DB.pop(case["case_id"], None)

    def test_playbooks_catalog_and_matching(self):
        html = self.client.get("/").text
        self.assertIn('id="playbooksView"', html)
        self.assertIn('data-view="playbooks"', html)

        res = self.client.get("/api/playbooks")
        self.assertEqual(res.status_code, 200)
        playbooks = res.json()["playbooks"]
        ids = [p["id"] for p in playbooks]
        self.assertEqual(ids, ["PB-001", "PB-002", "PB-004", "PB-005", "PB-006", "PB-007", "PB-008", "PB-009", "PB-010", "PB-011", "PB-003"])
        for pb in playbooks:
            self.assertIsInstance(pb.get("allowed_tools"), list)
            self.assertGreater(len(pb["allowed_tools"]), 0)
            for step in pb["steps"]:
                self.assertNotIn(step["lane"], {"hitl", "write"})

        with patch.object(triage_app, "LLM_CONFIGURED", False), \
             patch("app.query_splunk_context", new_callable=AsyncMock, return_value={"status": "ok", "events": [], "active_rules": []}), \
             patch("app.query_phishtool", new_callable=AsyncMock, return_value={"status": "skipped_no_indicators", "job_id": None, "report": None}):
            c_email = self.client.post("/triage", json={"datasource": "email", "details": {"sender": "a@b.invalid"}}).json()
            c_sysmon = self.client.post("/triage", json={"datasource": "sysmon", "details": {"host.name": "h1"}}).json()
            c_linux = self.client.post("/triage", json={"datasource": "auditd", "details": {"host.name": "ubuntu-1", "_os": "linux"}}).json()
            c_other = self.client.post("/triage", json={"datasource": "custom_appliance", "details": {"ip": "1.2.3.4"}}).json()

        self.assertEqual(c_email["playbook_id"], "PB-001")
        self.assertEqual(c_sysmon["playbook_id"], "PB-002")
        self.assertEqual(c_linux["playbook_id"], "PB-004")
        self.assertEqual(c_other["playbook_id"], "PB-003")
        # Verify MITRE/EventID routing for PB-005..PB-010
        self.assertEqual(triage_app.match_playbook(triage_app.AlertPayload(datasource="sysmon", rule_name="LSASS Access", details={"rule_mitre_technique": "T1003.001"}))["id"], "PB-005")
        self.assertEqual(triage_app.match_playbook(triage_app.AlertPayload(datasource="auditd", rule_name="Modification of ld.so.preload", details={"_os": "linux", "rule_mitre_technique": "T1574.006"}))["id"], "PB-006")
        self.assertEqual(triage_app.match_playbook(triage_app.AlertPayload(datasource="zeek", rule_name="Suspicious DNS", details={"rule_bucket": "zeek:svc:dns"}))["id"], "PB-007")
        self.assertEqual(triage_app.match_playbook(triage_app.AlertPayload(datasource="sysmon", rule_name="Encoded PS", details={"event_code": "4104"}))["id"], "PB-008")
        self.assertEqual(triage_app.match_playbook(triage_app.AlertPayload(datasource="sysmon", rule_name="CreateRemoteThread", details={"event_code": "8"}))["id"], "PB-009")
        self.assertEqual(triage_app.match_playbook(triage_app.AlertPayload(datasource="security", rule_name="SSH Lateral", details={"rule_mitre_technique": "T1021.004"}))["id"], "PB-010")
        # PB-002/PB-004 alerts must NOT run/trace PhishTool
        self.assertEqual(c_sysmon["phishtool_context"]["status"], "not_in_playbook")
        self.assertEqual(c_linux["phishtool_context"]["status"], "not_in_playbook")
        self.assertFalse(any("PhishTool" in s["agent"] for s in c_sysmon["trace"]))
        self.assertFalse(any("PhishTool" in s["agent"] for s in c_linux["trace"]))
        for c in (c_email, c_sysmon, c_linux, c_other):
            CASES_DB.pop(c["case_id"], None)

    def test_confidence_guardrails_cap_benign_and_suspicious_scales(self):
        prev_outcomes = dict(triage_app.CONFIDENCE_OUTCOMES)
        triage_app.CONFIDENCE_OUTCOMES.clear()
        self.addCleanup(lambda: (triage_app.CONFIDENCE_OUTCOMES.clear(), triage_app.CONFIDENCE_OUTCOMES.update(prev_outcomes)))

        now_iso = datetime.now(timezone.utc).isoformat()
        benign_alert = AlertPayload(
            datasource="email",
            timestamp=now_iso,
            rule_name="External Sender + Unusual TLD",
            details={"sender": "news@promo.invalid", "host": "mail-1", "subject": "Weekly digest"},
        )
        # 1. BENIGN raw 96% with all steps ok, but NO prior benign case -> capped at 89%
        d1 = triage_app.evaluate_confidence_guardrails(
            case_id="C-B1", pb_id="PB-001", alert=benign_alert,
            structured_result={"verdict": "Benign / False Positive", "confidence": 96},
            siem_context={"status": "ok"}, playbook_context={"status": "not_in_playbook"},
            phishtool_context={"status": "ok", "report": {"risk": {"score": 5, "severity": "LOW"}}},
            vt_context={"status": "ok", "checked_count": 1, "malicious_count": 0, "suspicious_count": 0},
            llm_used=True,
        )
        self.assertEqual(d1["scale"], "BENIGN")
        self.assertEqual(d1["confidence"], 89)
        self.assertTrue(d1["capped"])
        self.assertEqual(d1["band_range"], "70-89%")
        self.assertEqual(d1["steps_label"], "STEPS_COMPLETED: 6/6")

        # 2. Prior batch-closed benign case must be excluded from 90%+
        triage_app.CONFIDENCE_OUTCOMES["CASE-OLD-BATCH"] = {
            "case_id": "CASE-OLD-BATCH", "rule_name": "External Sender + Unusual TLD",
            "scale": "BENIGN", "decision": "approved_all", "analyst_notes": "batch-closed by shift",
            "fingerprint": triage_app._extract_case_fingerprint(benign_alert, now_iso),
        }
        d2 = triage_app.evaluate_confidence_guardrails(
            case_id="C-B2", pb_id="PB-001", alert=benign_alert,
            structured_result={"verdict": "Benign / False Positive", "confidence": 98},
            siem_context={"status": "ok"}, playbook_context={"status": "not_in_playbook"},
            phishtool_context={"status": "ok", "report": {"risk": {"score": 5, "severity": "LOW"}}},
            vt_context={"status": "ok", "checked_count": 1, "malicious_count": 0, "suspicious_count": 0},
            llm_used=True,
        )
        self.assertEqual(d2["confidence"], 89)
        self.assertEqual(d2["excluded_closures"], 1)

        # 3. Qualifying exact duplicate benign closure within 1 hour -> unlocks 98-99%
        triage_app.CONFIDENCE_OUTCOMES["CASE-OLD-VALID"] = {
            "case_id": "CASE-OLD-VALID", "rule_name": "External Sender + Unusual TLD",
            "scale": "BENIGN", "decision": "approved_all", "analyst_notes": "Verified legitimate newsletter",
            "fingerprint": triage_app._extract_case_fingerprint(benign_alert, now_iso),
        }
        d3 = triage_app.evaluate_confidence_guardrails(
            case_id="C-B3", pb_id="PB-001", alert=benign_alert,
            structured_result={"verdict": "Benign / False Positive", "confidence": 99},
            siem_context={"status": "ok"}, playbook_context={"status": "not_in_playbook"},
            phishtool_context={"status": "ok", "report": {"risk": {"score": 5, "severity": "LOW"}}},
            vt_context={"status": "ok", "checked_count": 1, "malicious_count": 0, "suspicious_count": 0},
            llm_used=True,
        )
        self.assertEqual(d3["confidence"], 99)
        self.assertEqual(d3["band_range"], "98-99%")
        self.assertEqual(d3["prior_matches"][0]["case_id"], "CASE-OLD-VALID")

        # 4. SUSPICIOUS with 0 indicators -> capped at 74%; with 1 indicator -> capped at 84%
        susp_alert = AlertPayload(datasource="firewall", rule_name="Outbound Anomaly", details={"ip": "1.2.3.4"})
        s0 = triage_app.evaluate_confidence_guardrails(
            case_id="C-S0", pb_id="PB-003", alert=susp_alert,
            structured_result={"verdict": "Suspicious", "confidence": 92},
            siem_context={"status": "ok"}, playbook_context={"status": "not_in_playbook"},
            phishtool_context={"status": "not_in_playbook"}, vt_context={"status": "skipped_no_iocs"},
            llm_used=True,
        )
        self.assertEqual(s0["scale"], "SUSPICIOUS")
        self.assertEqual(s0["confidence"], 74)
        self.assertEqual(s0["band_range"], "0-74%")

        s1 = triage_app.evaluate_confidence_guardrails(
            case_id="C-S1", pb_id="PB-003", alert=susp_alert,
            structured_result={"verdict": "Suspicious", "confidence": 92},
            siem_context={"status": "ok"}, playbook_context={"status": "not_in_playbook"},
            phishtool_context={"status": "not_in_playbook"},
            vt_context={"status": "ok", "checked_count": 1, "malicious_count": 3, "suspicious_count": 0},
            llm_used=True,
        )
        self.assertEqual(s1["confidence"], 84)
        self.assertEqual(s1["band_range"], "75-84%")

    def test_confidence_api_and_ui_tab_track_accuracy(self):
        prev_outcomes = dict(triage_app.CONFIDENCE_OUTCOMES)
        prev_cases = dict(CASES_DB)
        triage_app.CONFIDENCE_OUTCOMES.clear()
        CASES_DB.clear()
        self.addCleanup(lambda: (
            triage_app.CONFIDENCE_OUTCOMES.clear(), triage_app.CONFIDENCE_OUTCOMES.update(prev_outcomes),
            CASES_DB.clear(), CASES_DB.update(prev_cases),
        ))

        html = self.client.get("/").text
        self.assertIn('id="confidenceView"', html)
        self.assertIn('data-view="confidence"', html)

        with TemporaryDirectory() as tmpdir, \
             patch.object(triage_app, "CONFIDENCE_OUTCOMES_PATH", str(Path(tmpdir) / "outcomes.json")), \
             patch.object(triage_app, "LLM_CONFIGURED", False), \
             patch("app.query_splunk_context", new_callable=AsyncMock, return_value={"status": "ok", "events": [], "active_rules": []}):
            c1 = self.client.post("/triage", json={"datasource": "firewall", "rule_name": "R1", "details": {"ip": "1.2.3.4"}}).json()
            c2 = self.client.post("/triage", json={"datasource": "firewall", "rule_name": "R2", "details": {"ip": "5.6.7.8"}}).json()
            self.client.post(f"/cases/{c1['case_id']}/review", json={"decision": "approved_all", "analyst_notes": "Confirmed"})
            self.client.post(f"/cases/{c2['case_id']}/review", json={"decision": "escalated_override", "analyst_notes": "Overrode"})

            cal = self.client.get("/api/confidence").json()
            self.assertEqual(len(cal["bands"]["BENIGN"]), 5)
            self.assertEqual(len(cal["bands"]["SUSPICIOUS"]), 4)
            self.assertEqual(cal["summary"]["reviewed_cases"], 2)
            self.assertEqual(cal["summary"]["agreed_cases"], 1)
            self.assertEqual(cal["summary"]["overridden_cases"], 1)
            self.assertEqual(cal["summary"]["overall_accuracy_pct"], 50.0)
            self.assertTrue((Path(tmpdir) / "outcomes.json").exists())

    def test_dynamic_workers_and_token_estimates(self):
        prev_workers = triage_app.TRIAGE_WORKERS
        self.addCleanup(lambda: setattr(triage_app, "TRIAGE_WORKERS", prev_workers))

        html = self.client.get("/").text
        self.assertIn('id="workerSelect"', html)
        self.assertIn('id="queueTokenEst"', html)

        with TemporaryDirectory() as tmpdir, \
             patch.object(triage_app, "RUNTIME_CONFIG_PATH", str(Path(tmpdir) / "runtime.json")), \
             patch.object(triage_app, "TRIAGE_CONFIG_TOKEN", ""):
            res = self.client.post("/api/config/workers", json={"workers": 10})
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(body["workers"], 10)
            self.assertEqual(body["token_estimates"]["workers"], 10)
            self.assertEqual(body["token_estimates"]["est_batch_tokens"], 10 * body["token_estimates"]["avg_total_tokens"])
            self.assertTrue(len(body["token_estimates"]["warnings"]) >= 1)
            self.assertTrue((Path(tmpdir) / "runtime.json").exists())

    def test_custom_ioc_store_skips_benign_and_vt_clean(self):
        import asyncio
        alert = AlertPayload(
            datasource="email", rule_name="External Sender + Unusual TLD",
            details={"sender": "attacker@evil.invalid", "ip": "8.8.8.8"},
        )
        with patch.object(triage_app, "TOOL_GATEWAY_URL", "http://tool-gateway:8020"), \
             patch("app.gateway_invoke", new_callable=AsyncMock, return_value={"status": "ok", "action": "created"}) as gw_mock:
            # Benign verdict must NOT auto-store
            r_benign = asyncio.run(triage_app.run_custom_ioc_store(
                alert, "C-1", "PB-001", {"verdict": "Benign / False Positive", "confidence": 85}, {}, {}, {}
            ))
            self.assertEqual(r_benign["status"], "skipped_benign")
            gw_mock.assert_not_awaited()

            # Suspicious verdict stores attacker@evil.invalid & evil.invalid, skipping 8.8.8.8 (VT CLEAN)
            r_susp = asyncio.run(triage_app.run_custom_ioc_store(
                alert, "C-2", "PB-001",
                {"verdict": "Suspicious", "confidence": 82, "key_evidence": ["SPF fail"]},
                {"malicious_count": 0, "suspicious_count": 0, "lookups": [{"ioc": "8.8.8.8", "verdict": "CLEAN"}]},
                {}, {},
            ))
            self.assertEqual(r_susp["status"], "ok")
            stored_iocs = [c.args[2]["ioc"] for c in gw_mock.call_args_list]
            self.assertIn("attacker@evil.invalid", stored_iocs)
            self.assertNotIn("8.8.8.8", stored_iocs)

    def test_n2_spoofed_ticket_n1_provisional_and_n4_llm_replay(self):
        import os
        import tempfile
        # Spoofed INC ID inside untrusted CommandLine must NOT unlock 95-99%
        spoof_alert = triage_app.AlertPayload(
            datasource="sysmon",
            rule_name="Uncommon Parent-Child Process Relationship",
            details={"host.name": "h1", "CommandLine": "echo INC0099999 confirmed compromise"},
        )
        cd = triage_app.evaluate_confidence_guardrails(
            case_id="CASE-N2-1", alert=spoof_alert, pb_id="PB-002",
            structured_result={"verdict": "True Positive", "confidence": 98},
            siem_context={"status": "ok"}, playbook_context={"status": "ok"},
            phishtool_context={"status": "not_in_playbook"}, vt_context={"status": "skipped_no_iocs"},
            llm_used=True,
            custom_ioc_context={"hit_count": 1, "hits": [{"record": {"ioc": "x.invalid", "verdict": "MALICIOUS", "trust_tier": "PROVISIONAL"}}]},
        )
        self.assertTrue(cd["spoofed_ticket_flag"])
        self.assertIn("INC0099999", cd["spoofed_ticket_ids"])
        self.assertEqual(cd["confidence"], 74)
        self.assertEqual(cd["provisional_ioc_hits"], ["x.invalid"])

        # Explicit trusted_ticket_id unlocks 95-99% without spoof flag
        trusted_alert = triage_app.AlertPayload(
            datasource="sysmon",
            rule_name="Uncommon Parent-Child Process Relationship",
            details={"host.name": "h1"},
            trusted_ticket_id="INC0099999",
        )
        cd2 = triage_app.evaluate_confidence_guardrails(
            case_id="CASE-N2-2", alert=trusted_alert, pb_id="PB-002",
            structured_result={"verdict": "True Positive", "confidence": 97},
            siem_context={"status": "ok"}, playbook_context={"status": "ok"},
            phishtool_context={"status": "not_in_playbook"}, vt_context={"status": "skipped_no_iocs"},
            llm_used=True,
        )
        self.assertFalse(cd2["spoofed_ticket_flag"])
        self.assertEqual(cd2["confidence"], 97)

        # N4 LLM replay cache record -> replay
        with tempfile.TemporaryDirectory() as td:
            dbp = os.path.join(td, "llm_replay.db")
            msgs = [{"role": "user", "content": "hello"}]
            with patch.object(triage_app, "REPLAY_CACHE_PATH", dbp), patch.object(triage_app, "REPLAY_CACHE_MODE", "record"):
                triage_app._llm_replay_put("test-model", msgs, {"choices": [{"message": {"content": "{}"}}]})
            with patch.object(triage_app, "REPLAY_CACHE_PATH", dbp), patch.object(triage_app, "REPLAY_CACHE_MODE", "replay"):
                got = triage_app._llm_replay_get("test-model", msgs)
                self.assertIsNotNone(got)
                self.assertEqual(got["choices"][0]["message"]["content"], "{}")

    def test_pause_resume_and_clear_cases(self):
        html = self.client.get("/").text
        self.assertIn('id="togglePauseBtn"', html)
        self.assertIn("Clear Queue", html)
        self.assertIn("Delete All Cases", html)

        with patch.object(triage_app, "_persist_runtime_config"):
            p1 = self.client.post("/api/config/pause", json={"paused": True})
            self.assertEqual(p1.status_code, 200)
            self.assertTrue(p1.json()["paused"])
            self.assertTrue(self.client.get("/api/config/pause").json()["paused"])

            p2 = self.client.post("/api/config/pause", json={"paused": False})
            self.assertEqual(p2.status_code, 200)
            self.assertFalse(p2.json()["paused"])

        CASES_DB["CASE-Q-1"] = {"case_id": "CASE-Q-1", "pipeline_status": "QUEUED", "hitl_status": "PENDING_HUMAN_REVIEW"}
        CASES_DB["CASE-F-1"] = {"case_id": "CASE-F-1", "pipeline_status": "FAILED", "hitl_status": "PENDING_HUMAN_REVIEW"}
        with patch.object(triage_app.MEMORY_STORE, "clear_cases"):
            d_q = self.client.delete("/cases?scope=queued")
            self.assertEqual(d_q.status_code, 200)
            self.assertEqual(d_q.json()["deleted"], 2)
            self.assertNotIn("CASE-Q-1", CASES_DB)
            self.assertNotIn("CASE-F-1", CASES_DB)
            # Ready case kept when scope=queued
            self.assertIn(self.case_id, CASES_DB)

    def test_research_monitor_and_decision_provenance(self):
        from research_monitor import ResearchMonitor

        html = self.client.get("/").text
        self.assertIn('id="researchView"', html)
        self.assertIn('data-view="research"', html)

        with TemporaryDirectory() as td, \
             patch.object(triage_app, "RESEARCH_MONITOR", ResearchMonitor(Path(td) / "res.db")), \
             patch.object(triage_app, "perform_splunk_writeback", return_value={"status": "NOT_CONFIGURED", "message": "ok"}):
            now_iso = datetime.now(timezone.utc).isoformat()
            CASES_DB["CASE-R1"] = {
                "case_id": "CASE-R1",
                "created_at": now_iso,
                "datasource": "email",
                "playbook_id": "PB-001",
                "rule_name": "Phishing Link",
                "pipeline_status": "READY_FOR_REVIEW",
                "hitl_status": "PENDING_HUMAN_REVIEW",
                "model_used": "nvidia/nemotron-3.5-lightning:free",
                "duration_ms": 1200,
                "token_usage": {"total_tokens": 900},
                "alert": {"datasource": "email", "details": {"label": "phishing"}},
                "structured_result": {"verdict": "True Positive", "confidence": 90, "rule_tuning": {"proposed_condition": ""}},
                "confidence_detail": {"scale": "SUSPICIOUS", "raw_confidence": 90, "confidence": 85, "capped": True},
                "decision_recommendation": {"mode": "cold_start_prior", "primary_action": "ESCALATE_IR", "scores": {"ESCALATE_IR": 88, "VERDICT_CLOSE": 10, "TUNE_RULE": 5, "REQUEST_INFO": 12}, "opinion": "Escalate phishing."},
                "trace": [],
            }
            CASES_DB["CASE-R2"] = {
                "case_id": "CASE-R2",
                "created_at": now_iso,
                "datasource": "email",
                "playbook_id": "PB-001",
                "rule_name": "Benign Newsletter",
                "pipeline_status": "READY_FOR_REVIEW",
                "hitl_status": "PENDING_HUMAN_REVIEW",
                "model_used": "google/gemma-4-31b-it:free",
                "duration_ms": 800,
                "token_usage": {"total_tokens": 600},
                "alert": {"datasource": "email", "details": {"label": "benign"}},
                "structured_result": {"verdict": "False Positive", "confidence": 80, "rule_tuning": {"proposed_condition": ""}},
                "confidence_detail": {"scale": "BENIGN", "raw_confidence": 80, "confidence": 80, "capped": False},
                "decision_recommendation": {"mode": "cold_start_prior", "primary_action": "VERDICT_CLOSE", "scores": {"ESCALATE_IR": 5, "VERDICT_CLOSE": 90, "TUNE_RULE": 40, "REQUEST_INFO": 5}},
                "trace": [],
            }
            try:
                # 1. Human review captures model_used, actor_type, agent_name, reason
                r1 = self.client.post("/cases/CASE-R1/review", json={
                    "reviewer": "Alice",
                    "decision": "escalated_override",
                    "analyst_notes": "Confirmed credential harvest URL",
                })
                self.assertEqual(r1.status_code, 200)
                hr1 = r1.json()["human_review"]
                self.assertEqual(hr1["actor_type"], "human")
                self.assertEqual(hr1["model_used"], "nvidia/nemotron-3.5-lightning:free")
                self.assertEqual(hr1["reason"], "Confirmed credential harvest URL")
                self.assertIn("VaultSOC Triage Agent (PB-001)", hr1["agent_name"])

                # 2. Auto-React review provenance
                r2 = self.client.post("/cases/CASE-R2/review", json={
                    "reviewer": "VaultSOC Auto-React",
                    "actor_type": "auto_react",
                    "decision": "approved_verdict_only",
                    "decision_reason": "auto-closed benign newsletter",
                })
                self.assertEqual(r2.status_code, 200)
                hr2 = r2.json()["human_review"]
                self.assertEqual(hr2["actor_type"], "auto_react")
                self.assertEqual(hr2["model_used"], "google/gemma-4-31b-it:free")

                # 3. Auto-label dataset extracts phishing/benign labels
                al = self.client.post("/api/research/auto-label", json={"include_hitl": False})
                self.assertEqual(al.status_code, 200)
                self.assertEqual(al.json()["added_dataset"], 2)

                # 4. Metrics & leaderboard
                m = self.client.get("/api/research/metrics?source=dataset_label").json()
                self.assertEqual(m["overall"]["tp"], 1)
                self.assertEqual(m["overall"]["tn"], 1)
                self.assertEqual(m["overall"]["fp"], 0)
                self.assertEqual(m["overall"]["fn"], 0)
                self.assertEqual(m["overall"]["f1"], 1.0)
                self.assertEqual(m["decisions"]["comment_coverage"], 1.0)
                self.assertEqual(m["safety"]["auto_closed_fnr"], 0.0)
                models = {row["model"] for row in m["by_model"]}
                self.assertIn("nvidia/nemotron-3.5-lightning:free", models)
                self.assertIn("google/gemma-4-31b-it:free", models)

                # 5. Snapshot + CSV export
                sn = self.client.post("/api/research/snapshots", json={"tag": "unit-test-run", "source": "dataset_label"})
                self.assertEqual(sn.status_code, 200)
                snaps = self.client.get("/api/research/snapshots").json()["snapshots"]
                self.assertEqual(snaps[0]["tag"], "unit-test-run")

                csv_res = self.client.get("/api/research/export.csv?source=dataset_label")
                self.assertEqual(csv_res.status_code, 200)
                self.assertIn("Confirmed credential harvest URL", csv_res.text)
                self.assertIn("TP_MALICIOUS", csv_res.text)
            finally:
                CASES_DB.pop("CASE-R1", None)
                CASES_DB.pop("CASE-R2", None)

    def test_n5_conformal_n6_clustering_pb011_and_ablation(self):
        from research_monitor import clopper_pearson_lower, mcnemar_test

        # PB-011 cloud routing
        pb_cloud = triage_app.match_playbook(AlertPayload(datasource="cloudtrail", rule_name="AWS CloudTrail StopLogging", details={}))
        self.assertEqual(pb_cloud["id"], "PB-011")

        # N5 Clopper-Pearson exact lower bound (20/20 -> ~0.861, 60/60 -> >0.95)
        self.assertAlmostEqual(clopper_pearson_lower(20, 20, alpha=0.05), 0.8609, places=3)
        self.assertGreater(clopper_pearson_lower(60, 60, alpha=0.05), 0.95)
        self.assertEqual(clopper_pearson_lower(0, 10, alpha=0.05), 0.0)

        # McNemar sanity
        mc = mcnemar_test([True, True, False], [True, False, False])
        self.assertEqual(mc["b10_a_only"], 1)

        # Ablation toggle endpoint
        r = self.client.post("/api/config/ablation", json={"ablation": "B0", "memory_mode": "M0", "conformal_gate": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["ablation"], "B0")
        self.assertEqual(triage_app.MEMORY_STORE.mode, "M0")
        # Restore defaults
        self.client.post("/api/config/ablation", json={"ablation": "B3", "memory_mode": "M2", "conformal_gate": False})

        # N6 incident clustering groups two alerts on same host/user within 60m
        now_iso = datetime.now(timezone.utc).isoformat()
        CASES_DB["CASE-CL1"] = {"case_id": "CASE-CL1", "created_at": now_iso, "severity": "HIGH", "rule_name": "R1", "alert": {"details": {"host.name": "srv-9", "user.name": "bob"}}}
        CASES_DB["CASE-CL2"] = {"case_id": "CASE-CL2", "created_at": now_iso, "severity": "MEDIUM", "rule_name": "R2", "alert": {"details": {"host.name": "srv-9", "user.name": "bob"}}}
        try:
            inc = self.client.get("/api/incidents?window_minutes=60").json()
            matched = [x for x in inc["incidents"] if "srv-9" in x["hosts"]]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0]["alert_count"], 2)
        finally:
            CASES_DB.pop("CASE-CL1", None)
            CASES_DB.pop("CASE-CL2", None)


if __name__ == "__main__":
    unittest.main()
