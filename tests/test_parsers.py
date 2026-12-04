import json
import unittest
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from src.ingest import InputError, parse_file
from src.models import LogEvent, Severity, SourceType
from src.parsers import docker, linux, windows

SAMPLES = Path(__file__).resolve().parents[1] / "sample_logs"


class LinuxParserTests(unittest.TestCase):
    def test_journal_export_normalizes_fields_and_preserves_priority(self):
        result = parse_file(SAMPLES / "linux/system.jsonl", SourceType.LINUX)
        self.assertEqual(result.malformed_count, 0)
        self.assertEqual(len(result.events), 12)
        event = result.events[4]
        self.assertIsInstance(event, LogEvent)
        self.assertEqual(event.source_type, SourceType.LINUX)
        self.assertEqual(event.timestamp, datetime(2026, 6, 12, 9, 0, 4, tzinfo=UTC))
        self.assertEqual(event.hostname, "vm.example.test")
        self.assertEqual(event.service, "nginx.service")
        self.assertEqual(event.severity, Severity.ERROR)
        self.assertEqual(event.raw_severity, "3")
        self.assertIsNone(event.event_id)
        self.assertIn("Permission denied", event.message)
        self.assertEqual(result.events[5].service, "nginx.service")
        self.assertEqual(result.events[6].service, "backup")

    def test_journal_priority_mapping(self):
        expected = (
            Severity.EMERGENCY, Severity.ALERT, Severity.CRITICAL, Severity.ERROR,
            Severity.WARNING, Severity.NOTICE, Severity.INFO, Severity.DEBUG, Severity.UNKNOWN,
        )
        for priority, severity in enumerate(expected):
            with self.subTest(priority=priority):
                event = linux.parse_line(json.dumps({"MESSAGE": "test", "PRIORITY": priority}))
                self.assertEqual(event.severity, severity)
                self.assertEqual(event.raw_severity, priority)

    def test_journal_text_extracts_process_and_leaves_priority_unknown(self):
        result = parse_file(SAMPLES / "linux/journal.txt", SourceType.LINUX)
        self.assertEqual(result.malformed_count, 0)
        event = result.events[1]
        self.assertEqual(event.service, "nginx")
        self.assertEqual(event.hostname, "vm.example.test")
        self.assertEqual(event.timestamp, datetime(2026, 6, 12, 9, 0, 4, tzinfo=UTC))
        self.assertEqual(event.severity, Severity.UNKNOWN)
        self.assertIsNone(event.raw_severity)

    def test_journal_handles_binary_message_and_missing_metadata(self):
        event = linux.parse_line('{"MESSAGE":[99,97,102,195,169]}')
        self.assertEqual(event.message, "café")
        self.assertIsNone(event.hostname)
        self.assertIsNone(event.timestamp)
        self.assertIsNone(event.service)


class WindowsParserTests(unittest.TestCase):
    def test_event_array_preserves_provider_id_channel_and_levels(self):
        result = parse_file(SAMPLES / "windows/events.json", SourceType.WINDOWS)
        self.assertEqual(result.malformed_count, 0)
        self.assertEqual(len(result.events), 7)
        event = result.events[2]
        self.assertEqual(event.source_type, SourceType.WINDOWS)
        self.assertEqual(event.timestamp, datetime(2026, 6, 12, 9, 0, 2, tzinfo=UTC))
        self.assertEqual(event.hostname, "dc01.example.test")
        self.assertEqual(event.service, "Service Control Manager")
        self.assertEqual(event.event_id, 7000)
        self.assertEqual(event.severity, Severity.ERROR)
        self.assertEqual(event.raw_severity, 2)
        self.assertEqual(event.level_display_name, "Error")
        self.assertEqual(event.log_name, "System")
        self.assertIn("Demo Agent", event.message)

    def test_windows_numeric_level_mapping(self):
        expected = (
            Severity.UNKNOWN, Severity.CRITICAL, Severity.ERROR,
            Severity.WARNING, Severity.INFO, Severity.DEBUG,
        )
        for level, severity in enumerate(expected):
            with self.subTest(level=level):
                event = windows.parse_record({"Id": "7036", "Level": str(level)})
                self.assertEqual(event.event_id, 7036)
                self.assertEqual(event.severity, severity)
                self.assertEqual(event.raw_severity, str(level))

    def test_windows_display_level_fallback(self):
        event = windows.parse_record({"Message": "test", "LevelDisplayName": "Warning"})
        self.assertEqual(event.severity, Severity.WARNING)
        self.assertEqual(event.level_display_name, "Warning")
        self.assertIsNone(event.raw_severity)
        self.assertIsNone(event.event_id)

    def test_single_event_with_utf8_bom_and_legacy_timestamp(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "events.json"
            path.write_text('{"Id":4625,"TimeCreated":"/Date(1000-0500)/"}', encoding="utf-8-sig")
            result = parse_file(path, SourceType.WINDOWS)
        self.assertEqual(result.events[0].timestamp, datetime(1970, 1, 1, 0, 0, 1, tzinfo=UTC))
        self.assertEqual(result.events[0].message, "")

    def test_naive_windows_timestamp_remains_missing(self):
        event = windows.parse_record({"TimeCreated": "2026-06-12T09:00:00", "Id": 1014})
        self.assertIsNone(event.timestamp)


class DockerParserTests(unittest.TestCase):
    def test_timestamped_export_supports_container_name_and_app_json_levels(self):
        result = parse_file(
            SAMPLES / "docker/container.log", SourceType.DOCKER, container_name="demo-api",
        )
        self.assertEqual(result.malformed_count, 0)
        self.assertEqual(len(result.events), 10)
        event = result.events[8]
        self.assertEqual(event.source_type, SourceType.DOCKER)
        self.assertEqual(event.service, "demo-api")
        self.assertEqual(event.severity, Severity.WARNING)
        self.assertEqual(event.raw_severity, "warn")
        self.assertIn("Restart limit", event.message)
        self.assertIsNone(event.hostname)
        self.assertIsNone(event.event_id)

    def test_json_file_export_normalizes_offset_and_preserves_stream(self):
        result = parse_file(SAMPLES / "docker/container.jsonl", SourceType.DOCKER)
        self.assertEqual(result.malformed_count, 0)
        event = result.events[1]
        self.assertEqual(event.timestamp, datetime(2026, 6, 12, 9, 0, 1, 123456, tzinfo=UTC))
        self.assertEqual(event.stream, "stderr")
        self.assertEqual(event.severity, Severity.ERROR)
        self.assertEqual(event.raw_severity, "ERROR")
        self.assertFalse(event.message.endswith("\n"))
        self.assertIsNone(event.service)
        self.assertEqual(result.events[3].severity, Severity.UNKNOWN)

    def test_missing_docker_metadata_and_explicit_text_level(self):
        event = docker.parse_line("Error: demo startup")
        self.assertIsNone(event.timestamp)
        self.assertIsNone(event.service)
        self.assertEqual(event.severity, Severity.ERROR)
        self.assertEqual(event.raw_severity, "Error")

    def test_container_name_from_file_can_be_overridden(self):
        record = '{"log":"Health check","container_name":"from-file"}'
        self.assertEqual(docker.parse_line(record).service, "from-file")
        self.assertEqual(docker.parse_line(record, container_name="from-cli").service, "from-cli")

    def test_postgres_severities_after_nested_timestamp_and_process_id(self):
        for level, severity in (
            ("LOG", Severity.INFO), ("DEBUG3", Severity.DEBUG), ("WARNING", Severity.WARNING),
            ("FATAL", Severity.CRITICAL), ("PANIC", Severity.EMERGENCY),
        ):
            with self.subTest(level=level):
                message = f"2026-06-12 08:59:59.000 UTC [42] {level}: Example PostgreSQL message"
                event = docker.parse_line(f"2026-06-12T09:00:00.123456789Z {message}")
                self.assertEqual(event.timestamp, datetime(2026, 6, 12, 9, 0, 0, 123456, tzinfo=UTC))
                self.assertEqual(event.message, message)
                self.assertEqual(event.raw_severity, level)
                self.assertEqual(event.severity, severity)


class InputTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "export"

    def test_empty_input_for_each_source(self):
        for source in SourceType:
            with self.subTest(source=source):
                self.path.write_text(" \r\n\t\n", encoding="utf-8")
                result = parse_file(self.path, source)
                self.assertEqual(result.events, [])
                self.assertEqual(result.malformed_count, 0)
        self.path.write_text("[]", encoding="utf-8")
        self.assertEqual(parse_file(self.path, SourceType.WINDOWS).events, [])

    def test_windows_malformed_document_and_record(self):
        self.path.write_text('{"Id":', encoding="utf-8")
        with self.assertRaisesRegex(InputError, "Invalid Windows JSON at line 1"):
            parse_file(self.path, SourceType.WINDOWS)
        self.path.write_text("null", encoding="utf-8")
        with self.assertRaisesRegex(InputError, "object or an array"):
            parse_file(self.path, SourceType.WINDOWS)
        self.path.write_text('[false, {}, {"Id":4625}]', encoding="utf-8")
        result = parse_file(self.path, SourceType.WINDOWS)
        self.assertEqual(result.malformed_count, 2)
        self.assertEqual(len(result.events), 1)

    def test_line_parsers_skip_invalid_records_and_continue(self):
        for source, invalid, valid in (
            (SourceType.LINUX, '{"MESSAGE":', '{"MESSAGE":"still readable"}'),
            (SourceType.DOCKER, '{"log":', '{"log":"still readable"}'),
        ):
            with self.subTest(source=source):
                self.path.write_bytes(f"{invalid}\r\n\r\n{valid}\r\n".encode())
                result = parse_file(self.path, source)
                self.assertEqual(result.malformed_count, 1)
                self.assertEqual([event.message for event in result.events], ["still readable"])

    def test_invalid_encoding(self):
        self.path.write_bytes(b"\xff")
        with self.assertRaisesRegex(InputError, "must be UTF-8"):
            parse_file(self.path, SourceType.LINUX)

    def test_missing_input_path(self):
        with self.assertRaises(FileNotFoundError):
            parse_file(self.path, SourceType.LINUX)
