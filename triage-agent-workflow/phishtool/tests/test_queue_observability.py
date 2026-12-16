import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.main import HTML, queue_history, queue_stats
from app.worker import (
    COMPLETED_COUNTER_KEY,
    FAILED_COUNTER_KEY,
    HISTORY_KEY,
    OBSERVABILITY_MIGRATED_KEY,
    OBSERVABILITY_MIGRATION_VERSION,
    _execution_metadata,
    _initialize_observability,
    _recover_processing_jobs,
)


class FakePipeline:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    def llen(self, key):
        return self

    def get(self, key):
        return self

    def zcard(self, key):
        return self

    async def execute(self):
        return [3, 1, b"4", b"2", 7]


class FakeRedis:
    def __init__(self, results=None):
        self.results = results or []

    def pipeline(self, transaction=False):
        return FakePipeline()

    async def zrevrange(self, key, start, stop):
        return ["job-new", "job-expired"][:stop + 1]

    async def mget(self, keys):
        return self.results


class FakeRecoveryRedis:
    def __init__(self):
        self.values = {
            "phish_result:job-a": json.dumps({"job_id": "job-a", "status": "processing"}),
            "phish_result:job-b": json.dumps({"job_id": "job-b", "status": "completed"}),
        }
        self.lists = {"phish_enrichment_processing": ["job-a", "job-b"]}

    async def lrange(self, key, start, stop):
        return list(self.lists.get(key, []))

    async def get(self, key):
        return self.values.get(key)

    async def set(self, key, value, ex=None):
        self.values[key] = value

    async def delete(self, key):
        self.lists.pop(key, None)

    async def lpush(self, key, *values):
        target = self.lists.setdefault(key, [])
        for value in values:
            target.insert(0, value)


class FakeMigrationPipeline:
    def __init__(self, redis):
        self.redis = redis
        self.commands = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    def zadd(self, key, values):
        self.commands.append(("zadd", key, values))
        return self

    def setnx(self, key, value):
        self.commands.append(("setnx", key, value))
        return self

    def set(self, key, value):
        self.commands.append(("set", key, value))
        return self

    async def execute(self):
        for command in self.commands:
            if command[0] == "zadd":
                self.redis.sorted_sets.setdefault(command[1], {}).update(command[2])
            elif command[0] == "setnx":
                self.redis.values.setdefault(command[1], str(command[2]))
            elif command[0] == "set":
                self.redis.values[command[1]] = str(command[2])
        return []


class FakeMigrationRedis:
    def __init__(self):
        self.values = {
            "phish_result:old-completed": json.dumps({"status": "completed", "completed_at": "2025-01-02T00:00:00+00:00"}),
            "phish_result:old-failed": json.dumps({"status": "failed"}),
            "phish_result:old-queued": json.dumps({"status": "queued"}),
        }
        self.sorted_sets = {}

    async def get(self, key):
        return self.values.get(key)

    async def scan_iter(self, match, count):
        for key in self.values:
            if key.startswith("phish_result:"):
                yield key

    def pipeline(self, transaction=True):
        return FakeMigrationPipeline(self)

    async def zcard(self, key):
        return len(self.sorted_sets.get(key, {}))

    async def zremrangebyrank(self, key, start, stop):
        values = self.sorted_sets.get(key, {})
        for member, _ in sorted(values.items(), key=lambda item: (item[1], item[0]))[start:stop + 1]:
            values.pop(member, None)


class QueueObservabilityTests(unittest.TestCase):
    def request(self, redis):
        app_state = SimpleNamespace(
            redis=redis,
            worker_task=SimpleNamespace(done=lambda: False),
        )
        return SimpleNamespace(app=SimpleNamespace(state=app_state))

    def test_operator_console_has_sync_and_queue_workflows(self):
        self.assertIn('id="analyzeNow"', HTML)
        self.assertIn('id="queueFile"', HTML)
        self.assertIn('id="statQueued"', HTML)
        self.assertIn('id="jobRows"', HTML)
        self.assertIn('id="jobDetail"', HTML)
        self.assertIn('aria-live="polite"', HTML)

    def test_stats_expose_ready_processing_and_terminal_counts(self):
        with patch.dict("os.environ", {"PHISH_GATEWAY_API_KEY": ""}):
            stats = asyncio.run(queue_stats(self.request(FakeRedis())))

        self.assertEqual(stats["queued"], 3)
        self.assertEqual(stats["processing"], 1)
        self.assertEqual(stats["processed_total"], 6)
        self.assertEqual(stats["completed_total"], 4)
        self.assertEqual(stats["failed_total"], 2)
        self.assertEqual(stats["history_retained"], 7)
        self.assertEqual(stats["worker_status"], "running")

    def test_history_includes_execution_steps_and_expired_result_marker(self):
        execution = {
            "tools_used": ["Python email stdlib parser"],
            "commands_executed": [],
            "commands_note": "No shell commands were executed.",
            "steps": [{"name": "rfc5322_headers_and_mime", "status": "ok", "duration_ms": 2}],
        }
        completed = {
            "job_id": "job-new",
            "kind": "eml",
            "status": "completed",
            "submitted_at": "2025-01-01T00:00:00+00:00",
            "execution": execution,
            "report": {
                "analysis": {"status": "completed"},
                "risk": {"score": 40, "severity": "SUSPICIOUS", "triggered_rules": ["SHORTENED_URL"]},
                "attachments": [],
                "urls": [{"url": "hxxps://example[.]invalid"}],
            },
        }
        redis = FakeRedis([json.dumps(completed), None])
        request = self.request(redis)

        with patch.dict("os.environ", {"PHISH_GATEWAY_API_KEY": ""}):
            history = asyncio.run(queue_history(request, limit=2))

        self.assertEqual(history["total"], 2)
        self.assertEqual(history["jobs"][0]["report_summary"]["risk_score"], 40)
        self.assertEqual(history["jobs"][0]["execution"], execution)
        self.assertEqual(history["jobs"][1]["status"], "expired")

    def test_execution_metadata_reports_tools_without_claiming_unconfigured_lookups_ran(self):
        metadata = _execution_metadata(
            {
                "analysis": {"steps": [
                    {"name": "rfc5322_headers_and_mime", "status": "completed", "duration_ms": 1},
                    {"name": "external_threat_intelligence", "status": "completed", "duration_ms": 0},
                ]},
                "domains": {
                    "dns": {"example.invalid": {"status": "skipped_invalid_domain"}},
                    "whois": {"example.invalid": {"status": "skipped_invalid_domain"}},
                },
                "urls": [{"resolution_status": "blocked_or_unavailable"}],
                "attachments": [],
                "threat_intelligence": {
                    "virustotal": {"status": "skipped_unconfigured"},
                    "abuseipdb": {"status": "skipped_unconfigured"},
                    "urlhaus": {"status": "skipped_unconfigured"},
                },
            },
            "started",
            "completed",
            1,
        )

        self.assertIn("Python email/email.policy stdlib parser", metadata["tools_used"])
        self.assertEqual(metadata["commands_executed"], [])
        self.assertEqual(metadata["network_actions"]["dns_domains"]["example.invalid"], "skipped_invalid_domain")
        self.assertEqual(metadata["network_actions"]["url_checks"], 1)
        self.assertEqual(
            metadata["network_actions"]["reputation_providers"]["virustotal"],
            "skipped_unconfigured",
        )

    def test_restart_recovery_requeues_only_nonterminal_jobs(self):
        redis = FakeRecoveryRedis()
        asyncio.run(_recover_processing_jobs(redis))

        self.assertEqual(redis.lists["phish_enrichment_queue"], ["job-a"])
        self.assertNotIn("phish_enrichment_processing", redis.lists)
        recovered = json.loads(redis.values["phish_result:job-a"])
        self.assertEqual(recovered["status"], "queued")
        self.assertTrue(recovered["recovered_after_restart"])

    def test_observability_migration_backfills_retained_legacy_results_once(self):
        redis = FakeMigrationRedis()
        asyncio.run(_initialize_observability(redis))
        asyncio.run(_initialize_observability(redis))

        self.assertEqual(redis.values[COMPLETED_COUNTER_KEY], "1")
        self.assertEqual(redis.values[FAILED_COUNTER_KEY], "1")
        self.assertEqual(redis.values[OBSERVABILITY_MIGRATED_KEY], OBSERVABILITY_MIGRATION_VERSION)
        self.assertEqual(len(redis.sorted_sets[HISTORY_KEY]), 3)


if __name__ == "__main__":
    unittest.main()
