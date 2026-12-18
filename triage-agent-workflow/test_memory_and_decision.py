"""Unit tests for VaultSOC Milestone 4: N10 MemoryStore & N9 DecisionAgent."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from decision_agent import DecisionAgent, hitl_to_action_targets  # noqa: E402
from memory_store import MemoryStore  # noqa: E402


class TestMemoryAndDecision(unittest.TestCase):
    def test_case_persistence_across_restart(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "mem.db"
            m1 = MemoryStore(db, mode="M2")
            m1.save_case({
                "case_id": "CASE-100",
                "created_at": "2026-12-18T00:00:00Z",
                "hitl_status": "PENDING_HUMAN_REVIEW",
                "pipeline_status": "READY_FOR_REVIEW",
                "rule_name": "Test Rule",
                "datasource": "linux",
                "alert": {"details": {"host.name": "ubuntu-1"}},
            })
            # Simulate container restart with fresh MemoryStore instance
            m2 = MemoryStore(db, mode="M2")
            loaded = m2.load_all_cases()
            self.assertIn("CASE-100", loaded)
            self.assertEqual(loaded["CASE-100"]["datasource"], "linux")

    def test_m0_m1_m2_trust_gate_against_unverified_poisoning(self):
        with tempfile.TemporaryDirectory() as td:
            for mode, expect_train, expect_fp in (("M0", 0, 0), ("M1", 1, 1), ("M2", 0, 0)):
                ms = MemoryStore(Path(td) / f"{mode}.db", mode=mode)
                ms.record_decision(
                    case_id="POISON-1",
                    rule_name="Evil Rule",
                    datasource="sysmon",
                    playbook_id="PB-002",
                    host="wkst-1",
                    user_name="alice",
                    process_name="powershell.exe",
                    parent_process="winword.exe",
                    ai_verdict="Benign",
                    ai_scale="BENIGN",
                    ai_confidence=95,
                    ai_scores={"VERDICT_CLOSE": 95},
                    ai_top_action="VERDICT_CLOSE",
                    hitl_decision="approved_verdict_only",
                    hitl_actions=hitl_to_action_targets("approved_verdict_only", "BENIGN"),
                    is_override=False,
                    override_rationale="auto-closed fake",
                    verified=False,  # unverified / auto-closed
                    features={"conf_norm": 0.95},
                    source="ai_self",
                )
                self.assertEqual(len(ms.get_training_rows()), expect_train, mode)
                self.assertEqual(ms.get_rule_profile("Evil Rule")["fp_count"], expect_fp, mode)
                self.assertEqual(len(ms.retrieve_similar_episodes(rule_name="Evil Rule")), expect_train, mode)

    def test_override_self_correction_and_conformal_defer(self):
        with tempfile.TemporaryDirectory() as td:
            ms = MemoryStore(Path(td) / "mem.db", mode="M2")
            da = DecisionAgent(ms)
            cd_benign = {
                "confidence": 88, "scale": "BENIGN", "steps_completed": 5, "steps_total": 5,
                "malicious_indicators": [], "provisional_ioc_hits": [], "spoofed_ticket_flag": False,
            }
            before = da.recommend(
                rule_name="Rule A", host="h1", user_name="bob", process_name="curl",
                confidence_detail=cd_benign, vt_context={}, playbook_context={},
            )
            self.assertEqual(before["primary_action"], "VERDICT_CLOSE")
            self.assertEqual(before["regime"], "cold_start_prior")

            # Analyst overrides to ESCALATE
            ms.record_decision(
                case_id="CASE-OV-1", rule_name="Rule A", datasource="linux", playbook_id="PB-004",
                host="h1", user_name="bob", process_name="curl", parent_process="bash",
                ai_verdict="Benign", ai_scale="BENIGN", ai_confidence=88,
                ai_scores=before["scores"], ai_top_action="VERDICT_CLOSE",
                hitl_decision="escalated_override",
                hitl_actions=hitl_to_action_targets("escalated_override", "BENIGN"),
                is_override=True, override_rationale="Actually exfil to unknown C2",
                verified=True, features=before["features"],
            )
            after = da.recommend(
                rule_name="Rule A", host="h1", user_name="bob", process_name="curl",
                confidence_detail=cd_benign, vt_context={}, playbook_context={},
            )
            self.assertLess(after["scores"]["VERDICT_CLOSE"], before["scores"]["VERDICT_CLOSE"])
            self.assertGreater(after["scores"]["ESCALATE_IR"], before["scores"]["ESCALATE_IR"])
            self.assertEqual(after["cited_overrides"][0]["case_id"], "CASE-OV-1")

            # Spoofed ticket triggers conformal defer
            cd_spoof = dict(cd_benign, spoofed_ticket_flag=True)
            spoof_rec = da.recommend(
                rule_name="Rule A", host="h2", user_name="c", process_name="bash",
                confidence_detail=cd_spoof, vt_context={}, playbook_context={},
            )
            self.assertTrue(spoof_rec["conformal_defer"])
            self.assertGreaterEqual(spoof_rec["scores"]["REQUEST_INFO"], 55)

    def test_online_retrain_and_rollback_safety(self):
        with tempfile.TemporaryDirectory() as td:
            ms = MemoryStore(Path(td) / "mem.db", mode="M2")
            da = DecisionAgent(ms)
            for i in range(40):
                is_bad = i % 2 == 0
                feats = {
                    "conf_norm": 0.9 if is_bad else 0.85,
                    "is_suspicious": 1.0 if is_bad else 0.0,
                    "is_benign": 0.0 if is_bad else 1.0,
                    "steps_ratio": 1.0,
                    "ind_count_norm": 0.75 if is_bad else 0.0,
                    "vt_mal": 1.0 if is_bad else 0.0,
                    "vt_clean": 0.0 if is_bad else 1.0,
                    "ioc_verified": 0.0, "ioc_provisional": 0.0,
                    "is_rare": 1.0 if is_bad else 0.0, "is_common": 0.0 if is_bad else 1.0,
                    "rule_fp_rate": 0.1 if is_bad else 0.8,
                    "entity_fp_rate": 0.1 if is_bad else 0.8,
                    "prior_override_flag": 0.0, "spoofed_ticket": 0.0,
                    "has_proposed_tuning": 0.0 if is_bad else 1.0,
                }
                dec = "escalated_override" if is_bad else "approved_all"
                ms.record_decision(
                    case_id=f"C-{i}", rule_name=f"R-{i%3}", datasource="sysmon", playbook_id="PB-002",
                    host=f"h-{i%4}", user_name="u", process_name="p", parent_process="pp",
                    ai_verdict="TP" if is_bad else "Benign", ai_scale="SUSPICIOUS" if is_bad else "BENIGN",
                    ai_confidence=90 if is_bad else 85, ai_scores={}, ai_top_action="",
                    hitl_decision=dec,
                    hitl_actions=hitl_to_action_targets(dec, "SUSPICIOUS" if is_bad else "BENIGN"),
                    is_override=False, override_rationale="", verified=True, features=feats,
                )
            res = da.maybe_retrain()
            self.assertEqual(res["status"], "updated")
            self.assertLess(res["holdout_brier"], 0.15)
            st = da.status()
            self.assertEqual(st["regime"], "blended_online")
            self.assertGreater(st["blend_weight"], 0.4)


if __name__ == "__main__":
    unittest.main()
