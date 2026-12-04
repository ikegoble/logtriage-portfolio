import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.analysis.gemini import (
    API_HOST, DEFAULT_MODEL, MAX_RESPONSE_BYTES, REPORT_SCHEMA, REQUEST_TIMEOUT,
    GeminiError, analyze_with_gemini, read_report,
)
from src.analysis.redaction import MAX_EVIDENCE, MAX_MESSAGE_CHARS, prepare_evidence
from src.filtering import Evidence
from src.main import main
from src.models import LogEvent, Severity, SourceType


def example_report():
    return {
        "summary": "The service could not open its key file.",
        "severity": "high",
        "likely_causes": [{"description": "File permissions may prevent access.", "evidence_ids": [1]}],
        "recommendations": ["Check the service account and file ownership."],
        "uncertainties": ["The logs do not show the file's permissions."],
    }


def gemini_response(report):
    return json.dumps({"candidates": [{
        "finishReason": "STOP",
        "content": {"parts": [
            {"thought": True, "text": "Unrelated internal reasoning."},
            {"text": json.dumps(report)},
        ]},
    }]}).encode()


def run_analysis(path, *flags):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        status = main(["analyze", "--source", "linux", "--file", str(path), *flags])
    return status, stdout.getvalue(), stderr.getvalue()


class RedactionTests(unittest.TestCase):
    def test_redacts_metadata_network_and_account_identifiers(self):
        message = (
            'Account Name: ALICE; Failed password for alice from 192.0.2.5; '
            'WINLAB.EXAMPLE.TEST connected to [2001:db8::1]; '
            '192.0.2.5:443; alice@example.test; host=internal01; '
            r'C:\Users\alicesmith\notes.txt; WORK\operator; '
            'S-1-5-21-12345-67890-1001; aa:bb:cc:dd:ee:ff; permission denied'
        )
        event = LogEvent(
            SourceType.WINDOWS, message, hostname="winlab.example.test",
            service="Service Control Manager", event_id=7000, severity=Severity.ERROR,
            raw_severity="field-with-raw-data", log_name="omitted-machine-channel",
        )
        record = prepare_evidence([Evidence(event, "windows event ID 7000")])[0]
        serialized = json.dumps(record).lower()
        for value in (
            "alice", "winlab.example.test", "192.0.2.5", "2001:db8::1", "internal01",
            "operator", "s-1-5-21", "aa:bb:cc", "raw_severity", "omitted-machine-channel",
        ):
            with self.subTest(value=value):
                self.assertNotIn(value, serialized)
        self.assertEqual(record["message"].count("[IP_1]"), 2)
        self.assertEqual(record["message"].count("[USER_1]"), 2)
        self.assertIn(record["hostname"], record["message"])
        self.assertIn("permission denied", record["message"])
        self.assertEqual(record["service"], "Service Control Manager")
        self.assertEqual(record["event_id"], 7000)
        self.assertEqual(event.message, message)

    def test_redacts_credential_forms_and_preserves_diagnostic_words(self):
        api_key_shape = "AIza" + "x" * 35
        message = (
            'DB_PASSWORD = "private words"; client_secret=private-one; '
            '"apiKey": "configured-key"; Authorization: Basic aGVsbG8=\n'
            'Cookie: session=session-secret\n'
            'postgresql://user:db-secret@db.example.test:5432/database?token=url-secret; '
            f'{api_key_shape}; Bearer bearer-secret; '
            '-----BEGIN OPENSSH PRIVATE KEY-----\nkey-body\n-----END OPENSSH PRIVATE KEY-----\n'
            'nginx.service: Permission denied'
        )
        record = prepare_evidence([Evidence(LogEvent(SourceType.LINUX, message), "severity error")])[0]
        for value in (
            "private words", "private-one", "configured-key", "aGVsbG8=", "session-secret",
            "db-secret", "url-secret", api_key_shape, "bearer-secret", "key-body",
        ):
            with self.subTest(value=value):
                self.assertNotIn(value, record["message"])
        self.assertIn("nginx.service: Permission denied", record["message"])

    def test_redacts_compound_fields_cli_flags_and_provider_tokens(self):
        for message, secrets in (
            ('{"clientSecret":"demo-client","idToken":"demo-id"}', ("demo-client", "demo-id")),
            ("PGPASSWORD=demo-pg AWS_SECRET_ACCESS_KEY=demo-aws", ("demo-pg", "demo-aws")),
            ('Authorization=Digest username="demo-account", response="demo-digest"',
             ("demo-account", "demo-digest")),
            ('service-cli --password "demo-flag with spaces" --api-key=demo-switch',
             ("demo-flag", "demo-switch")),
            ("Server=db;PWD={demo-braced;second}}part};Encrypt=yes", ("demo-braced", "second}}part")),
            ('{"credentials":{"part1":"demo-first","part2":"demo-second"}}',
             ("demo-first", "demo-second")),
            ('{"passwords":["demo-array-one","demo-array-two"]}', ("demo-array-one", "demo-array-two")),
            (r'{\"clientSecret\":\"demo-escaped\"}', ("demo-escaped",)),
            ("password=demo-first-part,another-part", ("demo-first-part", "another-part")),
            ("rejected xoxb-demo-token-markers-123456 and glpat-demo-token-markers",
             ("xoxb-demo-token-markers-123456", "glpat-demo-token-markers")),
        ):
            with self.subTest(message=message):
                event = LogEvent(SourceType.DOCKER, message + "\nPermission denied")
                record = prepare_evidence([Evidence(event, "severity error")])[0]
                for value in secrets:
                    self.assertNotIn(value, record["message"])
                self.assertIn("Permission denied", record["message"])

    def test_redacts_continued_and_malformed_credentials(self):
        for message, values in (
            ("Cookie: session=demo-cookie;\r\n  second=demo-folded\nConnection refused",
             ("demo-cookie", "demo-folded")),
            ("clientSecret: |\n  demo-line-one\n  demo-line-two\nConnection refused",
             ("demo-line-one", "demo-line-two")),
            ("privateKey=-----BEGIN PRIVATE KEY-----\ndemo-key-body\n"
             "-----END PRIVATE KEY-----\nConnection refused", ("demo-key-body",)),
        ):
            with self.subTest(message=message):
                event = LogEvent(SourceType.LINUX, message)
                record = prepare_evidence([Evidence(event, "severity error")])[0]
                for value in values:
                    self.assertNotIn(value, record["message"])
                self.assertIn("Connection refused", record["message"])

        event = LogEvent(SourceType.LINUX, 'Startup failed: credentials={"a":"demo-truncated",\n"b":"demo-tail')
        record = prepare_evidence([Evidence(event, "severity error")])[0]
        self.assertEqual(record["message"], "Startup failed: [SECRET]")

    def test_scrubs_control_sequences_and_container_name(self):
        message = 'ER\x1b[31mROR demo-east: ruser=tom rhost=server1 c:\\\\Users\\\\jane\\\\work'
        event = LogEvent(SourceType.DOCKER, message, service="demo-east")
        record = prepare_evidence([Evidence(event, "severity error")])[0]
        self.assertNotIn("\x1b", record["message"])
        self.assertNotIn("jane", record["message"])
        self.assertNotIn("demo-east", json.dumps(record))
        self.assertNotIn(" ruser=tom", record["message"])
        self.assertNotIn(" rhost=server1", record["message"])
        self.assertIn("ERROR " + record["service"], record["message"])

    def test_bounds_records_and_fields_without_exposing_partial_secrets(self):
        evidence = [
            Evidence(LogEvent(SourceType.LINUX, f"context {index}"), None)
            for index in range(MAX_EVIDENCE)
        ]
        body = "!" * (MAX_MESSAGE_CHARS - 20) + " password=" + "sensitive-piece" * 8
        evidence.append(Evidence(LogEvent(SourceType.LINUX, body), "severity error"))
        evidence.append(Evidence(LogEvent(SourceType.LINUX, "!" * 9_000), "severity error"))
        records = prepare_evidence(evidence)
        self.assertEqual(len(records), MAX_EVIDENCE)
        self.assertEqual([item["id"] for item in records], list(range(1, MAX_EVIDENCE + 1)))
        self.assertEqual(records[-2]["match_reason"], "severity error")
        self.assertNotIn("sensitive", records[-2]["message"])
        self.assertLessEqual(len(records[-2]["message"]), MAX_MESSAGE_CHARS)
        self.assertEqual(records[-1]["message"], "[LONG FIELD OMITTED]")


class GeminiTests(unittest.TestCase):
    def test_structured_report_accepts_uncertain_cause_and_ignores_thought_parts(self):
        report = example_report()
        self.assertEqual(read_report(gemini_response(report), {1}), report)
        report.update(severity="unknown", likely_causes=[])
        self.assertEqual(read_report(gemini_response(report), {1}), report)

    def test_rejects_invalid_reports(self):
        for changes in (
            {"severity": "urgent"}, {"summary": " "}, {"summary": "x" * 1_001},
            {"extra": "unexpected"}, {"recommendations": []}, {"uncertainties": "not a list"},
            {"likely_causes": [{"description": "Test", "evidence_ids": [2]}]},
            {"likely_causes": [{"description": "Test", "evidence_ids": [True]}]},
            {"likely_causes": [{"description": "Test", "evidence_ids": [1, 1]}]},
        ):
            with self.subTest(changes=list(changes)):
                report = example_report() | changes
                with self.assertRaises(GeminiError):
                    read_report(gemini_response(report), {1})

    def test_rejects_blocked_truncated_and_malformed_responses(self):
        for data, error in (
            (b'{"promptFeedback":{"blockReason":"SAFETY"}}', "blocked"),
            (b'{"candidates":[{"finishReason":"MAX_TOKENS"}]}', "did not complete"),
            (b'{"candidates":[{"finishReason":"STOP","content":{"parts":{}}}]}', "no usable"),
            (b'{"candidates":[]}', "one usable candidate"),
            (b'{"candidates":[],"candidates":[]}', "invalid JSON response"),
            (b'<html>Invalid response</html>', "invalid JSON response"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(GeminiError, error):
                read_report(data, {1})

    @patch("src.analysis.gemini.http.client.HTTPSConnection")
    def test_configuration_errors_do_not_open_network_connection(self, connect):
        for api_key, model, error in (
            ("", DEFAULT_MODEL, "Set GEMINI_API_KEY"),
            ("invalid\nheader", DEFAULT_MODEL, "invalid characters"),
            ("demo-key", "../other-endpoint", "Gemini model ID"),
        ):
            with (
                self.subTest(error=error),
                patch.dict(os.environ, {"GEMINI_API_KEY": api_key, "GEMINI_MODEL": model}, clear=True),
                self.assertRaisesRegex(GeminiError, error),
            ):
                analyze_with_gemini([{"id": 1}])
        connect.assert_not_called()

    @patch.dict(os.environ, {"GEMINI_API_KEY": "demo-key"}, clear=True)
    @patch("src.analysis.gemini.http.client.HTTPSConnection")
    def test_http_error_does_not_read_provider_body_or_follow_redirect(self, connect):
        response = connect.return_value.getresponse.return_value.__enter__.return_value
        for status in (302, 403, 429, 503):
            with self.subTest(status=status):
                connect.reset_mock()
                response.status = status
                with self.assertRaisesRegex(GeminiError, f"HTTP {status}"):
                    analyze_with_gemini([{"id": 1}])
                response.read.assert_not_called()
                connect.return_value.request.assert_called_once()
                connect.return_value.close.assert_called_once()

    @patch.dict(os.environ, {"GEMINI_API_KEY": "demo-key"}, clear=True)
    @patch("src.analysis.gemini.http.client.HTTPSConnection")
    def test_rejects_large_response_and_handles_timeout(self, connect):
        connection = connect.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"a" * (MAX_RESPONSE_BYTES + 1)
        with self.assertRaisesRegex(GeminiError, "exceeded the size limit"):
            analyze_with_gemini([{"id": 1}])
        response.read.assert_called_once_with(MAX_RESPONSE_BYTES + 1)
        connection.request.side_effect = TimeoutError("contains-private-network-detail")
        with self.assertRaisesRegex(GeminiError, r"^The Gemini request timed out\.$"):
            analyze_with_gemini([{"id": 1}])


class AnalysisCliTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name) / "sample.jsonl"
        self.file.write_text(json.dumps({
            "MESSAGE": (
                "Permission denied for user=alice password=mock-secret at 203.0.113.2 "
                '--password "demo-flag-value" clientSecret=demo-camel-value PGPASSWORD=demo-db-value'
            ),
            "_HOSTNAME": "alice-workstation.example.test", "PRIORITY": "3",
        }), encoding="utf-8")

    @patch("src.analysis.gemini.http.client.HTTPSConnection")
    def test_preview_is_offline_and_redacted(self, connect):
        status, stdout, stderr = run_analysis(self.file, "--json")
        self.assertEqual((status, stderr), (0, ""))
        output = json.loads(stdout)
        self.assertEqual(output["status"], "preview")
        self.assertEqual(output["evidence"][0]["match_reason"], "severity error")
        for value in ("alice", "mock-secret", "203.0.113.2", "demo-flag-value", "demo-camel-value", "demo-db-value"):
            self.assertNotIn(value, stdout)
        connect.assert_not_called()

    @patch.dict(os.environ, {"GEMINI_API_KEY": "demo-key", "GEMINI_MODEL": "gemini-test"}, clear=True)
    @patch("src.analysis.gemini.http.client.HTTPSConnection")
    def test_send_uses_exact_preview_and_accepts_validated_report(self, connect):
        _, preview, _ = run_analysis(self.file, "--json")
        connection = connect.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = gemini_response(example_report())

        status, stdout, stderr = run_analysis(self.file, "--send", "--json")
        self.assertEqual((status, stderr), (0, ""))
        output = json.loads(stdout)
        self.assertEqual(output["status"], "analyzed")
        self.assertEqual(output["model"], "gemini-test")
        self.assertEqual(output["report"], example_report())
        connect.assert_called_once_with(API_HOST, timeout=REQUEST_TIMEOUT)
        method, path = connection.request.call_args.args
        self.assertEqual((method, path), ("POST", "/v1beta/models/gemini-test:generateContent"))
        kwargs = connection.request.call_args.kwargs
        self.assertEqual(kwargs["headers"]["x-goog-api-key"], "demo-key")
        for value in (
            b"alice", b"mock-secret", b"203.0.113.2", b"demo-key",
            b"demo-flag-value", b"demo-camel-value", b"demo-db-value",
        ):
            self.assertNotIn(value, kwargs["body"])
        payload = json.loads(kwargs["body"])
        evidence = json.loads(payload["contents"][0]["parts"][0]["text"])["evidence"]
        self.assertEqual(evidence, json.loads(preview)["evidence"])
        self.assertEqual(evidence, output["evidence"])
        self.assertEqual(payload["generationConfig"]["responseJsonSchema"], REPORT_SCHEMA)
        self.assertIn("untrusted data", payload["systemInstruction"]["parts"][0]["text"])
        self.assertNotIn("tools", payload)

    @patch.dict(os.environ, {}, clear=True)
    @patch("src.analysis.gemini.http.client.HTTPSConnection")
    def test_send_without_key_and_send_with_no_evidence(self, connect):
        status, stdout, stderr = run_analysis(self.file, "--send")
        self.assertEqual((status, stdout), (2, ""))
        self.assertIn("Set GEMINI_API_KEY", stderr)
        self.file.write_text('{"MESSAGE":"Routine health check","PRIORITY":"6"}', encoding="utf-8")
        status, stdout, stderr = run_analysis(self.file, "--send", "--json")
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), {"status": "no_evidence", "evidence": []})
        connect.assert_not_called()

    @patch("src.main.analyze_with_gemini")
    def test_text_report_escapes_control_chars_and_displays_references(self, analyze):
        report = example_report() | {"summary": "Unexpected output \x1b[2J"}
        analyze.return_value = DEFAULT_MODEL, report
        status, stdout, stderr = run_analysis(self.file, "--send")
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn(r"\x1b[2J", stdout)
        self.assertNotIn("\x1b", stdout)
        self.assertIn("(evidence 1)", stdout)
