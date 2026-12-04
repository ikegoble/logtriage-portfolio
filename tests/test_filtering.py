import unittest
from pathlib import Path

from src.filtering import MAX_RESULTS, relevance_reason, select_evidence
from src.ingest import parse_file
from src.models import LogEvent, Severity, SourceType

SAMPLES = Path(__file__).resolve().parents[1] / "sample_logs"


class FilteringTests(unittest.TestCase):
    def test_selects_native_severity_and_deduplicates_context_in_file_order(self):
        events = [
            LogEvent(SourceType.LINUX, str(index), severity=(
                Severity.WARNING if index in (3, 5) else Severity.INFO
            ))
            for index in range(9)
        ]
        evidence = select_evidence(events)
        self.assertEqual([item.event.message for item in evidence], list("1234567"))
        self.assertEqual([item.event.message for item in evidence if item.match_reason], ["3", "5"])

    def test_failed_logon_uses_id_even_without_native_severity(self):
        failure = LogEvent(
            SourceType.WINDOWS, "Logon attempt rejected", event_id=4625,
            service="Microsoft-Windows-Security-Auditing", severity=Severity.INFO,
        )
        unrelated = LogEvent(
            SourceType.WINDOWS, "Regular task complete", event_id=4625, service="Other Provider",
        )
        self.assertEqual(relevance_reason(failure), "windows event ID 4625")
        self.assertIsNone(relevance_reason(unrelated))

    def test_message_fallback_uses_specific_patterns_only_for_unknown_levels(self):
        for message, expected in (
            ("No space left on device", "disk space"),
            ("connect ECONNREFUSED", "connectivity"),
            ("database connection failed", "connectivity"),
            ("bind: port is already allocated", "port binding"),
            ("environment variable DEMO_URL is required", "missing environment variable"),
            ("OOMKilled", "out of memory"),
            ("oom-kill:constraint=CONSTRAINT_MEMCG", "out of memory"),
            ("traceback (most recent call last):", "process crash"),
            ("permission denied", "permission"),
            ("Failed password for demo user", "authentication"),
            ("Name resolution for demo.example.test timed out", "DNS"),
        ):
            with self.subTest(message=message):
                self.assertEqual(
                    relevance_reason(LogEvent(SourceType.DOCKER, message)),
                    f"message indicates {expected}",
                )
        self.assertIsNone(relevance_reason(LogEvent(SourceType.DOCKER, "0 errors, 0 failed")))
        self.assertIsNone(relevance_reason(
            LogEvent(SourceType.DOCKER, "out of memory", severity=Severity.INFO),
        ))

    def test_output_limit_prioritizes_direct_matches(self):
        events = [
            LogEvent(SourceType.DOCKER, str(index), severity=(
                Severity.WARNING if index % 2 else Severity.INFO
            ))
            for index in range(2 * (MAX_RESULTS + 5))
        ]
        evidence = select_evidence(events)
        self.assertEqual(len(evidence), MAX_RESULTS)
        self.assertTrue(all(item.match_reason for item in evidence))
        self.assertEqual(evidence[-1].event.message, str(2 * MAX_RESULTS - 1))

    def test_no_matches_returns_no_context(self):
        self.assertEqual(select_evidence([]), [])
        self.assertEqual(select_evidence([LogEvent(SourceType.LINUX, "Network ready")]), [])

    def test_samples_contain_direct_matches_and_context(self):
        for relative_path, source, expected_matches in (
            ("linux/system.jsonl", SourceType.LINUX, 5),
            ("linux/journal.txt", SourceType.LINUX, 2),
            ("windows/events.json", SourceType.WINDOWS, 5),
            ("docker/container.log", SourceType.DOCKER, 6),
            ("docker/container.jsonl", SourceType.DOCKER, 1),
        ):
            with self.subTest(sample=relative_path):
                result = parse_file(SAMPLES / relative_path, source)
                evidence = select_evidence(result.events)
                self.assertEqual(sum(item.match_reason is not None for item in evidence), expected_matches)
                self.assertTrue(any(item.match_reason is None for item in evidence))
