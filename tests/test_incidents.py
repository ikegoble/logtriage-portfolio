import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from src.database.bundle import canonical_bundle, load_bundle, validate_bundle
from src.database.connection import StorageError, connect
from src.database.incidents import get_incident, init_database, list_incidents, save_incident
from src.main import main

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sample_logs/windows/analysis.json"
TEST_DSN = os.getenv("LOGTRIAGE_TEST_DATABASE_URL")


def run_cli(*args):
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        result = main(list(args))
    return result, stdout.getvalue(), stderr.getvalue()


class BundleTests(unittest.TestCase):
    def test_imports_sample_and_normalizes_timestamps_for_replay(self):
        payload = json.loads(SAMPLE.read_bytes())
        replay = load_bundle(SAMPLE)
        self.assertEqual(replay.source_type, "windows")
        self.assertEqual(replay.evidence[1]["event_id"], 4625)
        payload["evidence"][1]["timestamp"] = "2026-06-12T04:00:01-05:00"
        self.assertEqual(canonical_bundle(validate_bundle(payload)), canonical_bundle(replay))

    def test_rejects_preview_and_invalid_evidence(self):
        for change in (
            {"id": True}, {"timestamp": "2026-06-12T09:00:01"},
            {"event_id": 2**63}, {"message": "message\x00"}, {"source_type": "linux"},
            {"message": "\ud800"}, {"added": "raw key"},
        ):
            with self.subTest(change=change):
                payload = json.loads(SAMPLE.read_bytes())
                payload["evidence"][1].update(change)
                with self.assertRaises(StorageError):
                    validate_bundle(payload)
        with self.assertRaisesRegex(StorageError, "completed analysis"):
            validate_bundle({"status": "preview"})

    def test_rejects_bad_json_and_cause_references(self):
        with TemporaryDirectory() as directory:
            file = Path(directory) / "report.json"
            file.write_text('{"status":', encoding="utf-8")
            with self.assertRaisesRegex(StorageError, "not valid JSON"):
                load_bundle(file)
        payload = json.loads(SAMPLE.read_bytes())
        payload["report"]["likely_causes"][0]["evidence_ids"] = [100]
        with self.assertRaisesRegex(StorageError, "invalid evidence IDs"):
            validate_bundle(payload)

    @patch.dict(os.environ, {}, clear=True)
    def test_missing_database_configuration(self):
        status, stdout, stderr = run_cli("incidents", "list")
        self.assertEqual((status, stdout), (2, ""))
        self.assertIn("Set DATABASE_URL", stderr)

    @patch("src.main.save_incident", side_effect=StorageError("Database unavailable."))
    @patch("src.main.analyze_with_gemini")
    def test_analyze_returns_report_on_storage_failure(self, gemini, save):
        report = {
            "summary": "Nginx could not start.", "severity": "unknown", "likely_causes": [],
            "recommendations": ["Check file permissions."], "uncertainties": [],
        }
        gemini.return_value = "gemini-test", report
        status, stdout, stderr = run_cli(
            "analyze", "--source", "linux", "--file", str(ROOT / "sample_logs/linux/system.jsonl"),
            "--send", "--save", "--json",
        )
        self.assertEqual(status, 2)
        self.assertIn("Could not save incident", stderr)
        self.assertEqual(json.loads(stdout)["report"], report)
        self.assertNotIn("incident_id", json.loads(stdout))
        save.assert_called_once()


class IncidentCliTests(unittest.TestCase):
    @patch("src.incident_cli.list_incidents", return_value=[])
    def test_list_passes_validated_filters_and_utc_boundaries(self, query):
        status, stdout, stderr = run_cli(
            "incidents", "list", "--source", "windows", "--severity", "medium",
            "--event-id", "4625", "--service", "Microsoft-Windows-Security-Auditing",
            "--since", "2026-12-04", "--until", "2026-12-04T17:00:00-05:00",
            "--search", "permission denied", "--limit", "5", "--offset", "10", "--json",
        )
        self.assertEqual((status, json.loads(stdout), stderr), (0, [], ""))
        query.assert_called_once_with(
            source_type="windows", severity="medium", event_id=4625,
            service="Microsoft-Windows-Security-Auditing",
            since=datetime(2026, 12, 4, tzinfo=UTC), until=datetime(2026, 12, 4, 22, tzinfo=UTC),
            search="permission denied", limit=5, offset=10,
        )

    @patch("src.incident_cli.list_incidents")
    def test_invalid_filters_are_reported_before_querying(self, query):
        for flag, value, message in (
            ("--since", "2026-12-04T19:00:00", "timezone"),
            ("--search", " ", "nonempty"),
        ):
            with self.subTest(flag=flag):
                stderr = StringIO()
                with redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
                    main(["incidents", "list", flag, value])
                self.assertEqual(error.exception.code, 2)
                self.assertIn(message, stderr.getvalue())
        status, stdout, stderr = run_cli(
            "incidents", "list", "--since", "2026-12-05", "--until", "2026-12-04",
        )
        self.assertEqual((status, stdout), (2, ""))
        self.assertIn("--since must be earlier than --until", stderr)
        status, stdout, stderr = run_cli("incidents", "list", "--offset", "-1")
        self.assertEqual((status, stdout), (2, ""))
        self.assertIn("nonnegative PostgreSQL bigint", stderr)
        query.assert_not_called()

    @patch("src.incident_cli.get_incident")
    def test_show_exposes_evidence_metadata_and_escapes_log_controls(self, get_incident):
        incident = json.loads(SAMPLE.read_bytes())
        incident["created_at"] = "2026-12-04T12:00:00+00:00"
        incident["evidence"][1]["message"] += "\x1b[2J"
        get_incident.return_value = incident
        status, stdout, stderr = run_cli("incidents", "show", "1")
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("(evidence 3)", stdout)
        self.assertIn("service=Microsoft-Windows-Security-Auditing | event ID=4625", stdout)
        self.assertIn(r"Logon attempt rejected for [USER_1]\x1b[2J", stdout)
        self.assertNotIn("\x1b", stdout)


@unittest.skipUnless(TEST_DSN, "set LOGTRIAGE_TEST_DATABASE_URL to a dedicated test database")
class PostgreSQLTests(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"DATABASE_URL": TEST_DSN})
        environment.start()
        self.addCleanup(environment.stop)
        init_database()

    def distinct_bundle(self):
        payload = json.loads(SAMPLE.read_bytes())
        payload["report"]["summary"] += f" Test {uuid4()} and O'Reilly's service."
        payload["report"]["likely_causes"][0]["evidence_ids"] = [3, 1]
        payload["evidence"][0]["timestamp"] = None
        return validate_bundle(payload)

    def test_save_list_show_round_trip_and_repeat_schema_initialization(self):
        bundle = self.distinct_bundle()
        incident_id = save_incident(bundle)
        init_database()
        restored = get_incident(incident_id)
        self.assertEqual(restored["evidence"], bundle.evidence)
        self.assertEqual(restored["report"], bundle.report)
        self.assertEqual(save_incident(validate_bundle(restored)), incident_id)
        rows = list_incidents(source_type="windows", severity="medium", event_id=4625, limit=100)
        self.assertIn(incident_id, [row["id"] for row in rows])
        rows = list_incidents(source_type="linux", severity="critical", event_id=4625, limit=100)
        self.assertNotIn(incident_id, [row["id"] for row in rows])
        self.assertLessEqual(len(list_incidents(limit=1)), 1)
        self.assertIsNone(get_incident(2**63 - 1))

    def test_history_filters_and_pagination(self):
        bundle = self.distinct_bundle()
        summary = bundle.report["summary"] + " Literal 50%_load."
        report = {**bundle.report, "summary": summary}
        incident_id = save_incident(replace(bundle, report=report))
        created = datetime.fromisoformat(get_incident(incident_id)["created_at"])
        rows = list_incidents(
            source_type="windows", event_id=4625, service="microsoft-windows-security-auditing",
            since=created, until=created + timedelta(microseconds=1), search="50%_LOAD",
        )
        self.assertEqual([row["id"] for row in rows], [incident_id])
        for filters in (
            {"service": "Service Control Manager", "event_id": 4625},
            {"until": created},
            {"search": "50%load"},
            {"search": "%_O'Reilly"},
        ):
            with self.subTest(filters=filters):
                self.assertNotIn(incident_id, [row["id"] for row in list_incidents(**filters)])
        for term in ("ACCESS IS DENIED", "required permission"):
            with self.subTest(term=term):
                self.assertIn(incident_id, [row["id"] for row in list_incidents(search=term)])

        newest = save_incident(replace(bundle, report={**report, "summary": summary + " Follow-up."}))
        self.assertEqual(list_incidents(search=summary, limit=1)[0]["id"], newest)
        self.assertEqual(list_incidents(search=summary, limit=1, offset=1)[0]["id"], incident_id)

    def test_concurrent_replays_return_one_incident(self):
        bundle = self.distinct_bundle()
        with ThreadPoolExecutor(max_workers=4) as pool:
            incident_ids = list(pool.map(save_incident, [bundle] * 4))
        self.assertEqual(len(set(incident_ids)), 1)
        self.assertEqual(get_incident(incident_ids[0])["report"], bundle.report)

    @patch("src.main.analyze_with_gemini")
    def test_analyze_save_writes_redacted_evidence_and_report(self, gemini):
        report = {
            "summary": "Nginx could not start.", "severity": "unknown", "likely_causes": [],
            "recommendations": ["Check file permissions."], "uncertainties": [],
        }
        gemini.return_value = "gemini-test", report
        status, stdout, stderr = run_cli(
            "analyze", "--source", "linux", "--file", str(ROOT / "sample_logs/linux/system.jsonl"),
            "--send", "--save", "--json",
        )
        self.assertEqual((status, stderr), (0, ""))
        output = json.loads(stdout)
        stored = get_incident(output["incident_id"])
        self.assertEqual(stored["evidence"], gemini.call_args.args[0])
        self.assertEqual(stored["report"], report)
        self.assertNotIn("vm.example.test", json.dumps(stored))

    def test_foreign_key_failure_rolls_back_parent_and_children(self):
        bundle = self.distinct_bundle()
        broken_report = {
            **bundle.report,
            "likely_causes": [{"description": "Invalid citation", "evidence_ids": [4]}],
        }
        with self.assertRaisesRegex(StorageError, "23503"):
            save_incident(replace(bundle, report=broken_report))
        with connect() as connection:
            row = connection.execute(
                "SELECT id FROM logtriage.incidents WHERE summary = %s", (bundle.report["summary"],),
            ).fetchone()
        self.assertIsNone(row)
