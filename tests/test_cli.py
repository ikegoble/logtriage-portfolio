import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.main import MAX_MESSAGE_CHARS, main


class CliTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "export"

    def run_cli(self, source, *options):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["parse", "--source", source, "--file", str(self.path), *options])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_json_stays_machine_readable_with_malformed_record_warning(self):
        self.path.write_text(
            '{bad json}\n2026-06-12T09:00:00.000000001Z ERROR startup failed\n'
            '2026-06-12T09:00:01.000000001Z INFO shutdown complete\n', encoding="utf-8",
        )
        status, stdout, stderr = self.run_cli("docker", "--container", "demo", "--json")
        self.assertEqual(status, 0)
        self.assertIn("Skipped 1 malformed", stderr)
        result = json.loads(stdout)
        self.assertEqual(result["parsed_count"], 2)
        self.assertEqual(result["malformed_count"], 1)
        self.assertEqual(result["selected_count"], 2)
        self.assertEqual(result["events"][0]["timestamp"], "2026-06-12T09:00:00+00:00")
        self.assertEqual(result["events"][0]["service"], "demo")
        self.assertEqual(result["events"][0]["match_reason"], "severity error")
        self.assertIsNone(result["events"][1]["match_reason"])

    def test_terminal_output_escapes_untrusted_text(self):
        payload = {
            "MESSAGE": "terminal \x1b[2J\rspoof\nanother line\u202e",
            "_HOSTNAME": "demo\x07", "PRIORITY": "3",
        }
        self.path.write_text(json.dumps(payload), encoding="utf-8")
        status, stdout, stderr = self.run_cli("linux")
        self.assertEqual(status, 0)
        self.assertEqual(stderr, "")
        self.assertIn(r"terminal \x1b[2J\rspoof\nanother line\u202e", stdout)
        self.assertIn(r"host=demo\x07", stdout)
        self.assertEqual(len(stdout.splitlines()), 3)

    def test_missing_file_and_malformed_export_report_clean_errors(self):
        status, stdout, stderr = self.run_cli("linux")
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("No such file", stderr)
        self.path.write_text('{"Id"', encoding="utf-8")
        status, stdout, stderr = self.run_cli("windows", "--json")
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("Invalid Windows JSON", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_entirely_malformed_line_export_exits_with_error(self):
        self.path.write_text('{"MESSAGE"\n', encoding="utf-8")
        status, stdout, stderr = self.run_cli("linux", "--json")
        self.assertEqual(status, 2)
        self.assertEqual(json.loads(stdout)["parsed_count"], 0)
        self.assertIn("Skipped 1 malformed", stderr)

    def test_limits_bound_input_and_output(self):
        self.path.write_text('{"MESSAGE":"disk full"}\n{"MESSAGE":"network is unreachable"}\n',
                             encoding="utf-8")
        with patch("src.ingest.MAX_INPUT_BYTES", 10):
            status, _, stderr = self.run_cli("linux")
        self.assertEqual(status, 2)
        self.assertIn("input limit", stderr)
        with patch("src.ingest.MAX_RECORDS", 1):
            status, stdout, stderr = self.run_cli("linux", "--json")
        self.assertEqual(status, 0)
        self.assertIn("record limit", stderr)
        self.assertTrue(json.loads(stdout)["record_limit_reached"])
        self.assertEqual(json.loads(stdout)["parsed_count"], 1)

        self.path.write_text("ERROR " + "x" * MAX_MESSAGE_CHARS, encoding="utf-8")
        status, stdout, _ = self.run_cli("docker", "--json")
        self.assertEqual(status, 0)
        message = json.loads(stdout)["events"][0]["message"]
        self.assertEqual(len(message), MAX_MESSAGE_CHARS)
        self.assertTrue(message.endswith("…"))
