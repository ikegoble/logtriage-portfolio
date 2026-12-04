"""Parse journalctl JSON Lines and short-iso-precise text exports."""

import json
import re

from src.models import LogEvent, Severity, SourceType
from src.parsers.common import epoch_timestamp, integer, iso_timestamp, optional_text, original_level

PRIORITIES = dict(enumerate((
    Severity.EMERGENCY, Severity.ALERT, Severity.CRITICAL, Severity.ERROR,
    Severity.WARNING, Severity.NOTICE, Severity.INFO, Severity.DEBUG,
)))
JOURNAL_LINE = re.compile(
    r"^(?P<timestamp>\S+)\s+(?P<hostname>\S+)\s+"
    r"(?P<service>[^\s:\[]+)(?:\[\d+\])?:\s?(?P<message>.*)$"
)


def journal_message(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value:
        if all(type(byte) is int and 0 <= byte <= 255 for byte in value):
            return bytes(value).decode("utf-8", errors="replace")
        # systemd uses arrays for repeated fields as well as binary values.
        return next((item for item in value if isinstance(item, str)), None)
    return None


def parse_line(line: str) -> LogEvent | None:
    line = line.lstrip()
    if line.startswith("{"):
        return parse_record(json.loads(line))

    match = JOURNAL_LINE.fullmatch(line)
    if match is None:
        return None
    timestamp = iso_timestamp(match["timestamp"])
    if timestamp is None:
        return None
    return LogEvent(
        source_type=SourceType.LINUX,
        timestamp=timestamp,
        hostname=match["hostname"],
        service=match["service"],
        message=match["message"],
    )


def parse_record(record: dict) -> LogEvent | None:
    message = journal_message(record.get("MESSAGE"))
    if message is None:
        return None
    priority = original_level(record.get("PRIORITY"))
    # Manager events may name the affected unit separately from the emitter.
    service = next(
        (value for field in ("UNIT", "USER_UNIT", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "_COMM")
         if (value := optional_text(record.get(field))) is not None),
        None,
    )
    return LogEvent(
        source_type=SourceType.LINUX,
        timestamp=epoch_timestamp(record.get("__REALTIME_TIMESTAMP"), microseconds_per_unit=1),
        hostname=optional_text(record.get("_HOSTNAME")),
        service=service,
        severity=PRIORITIES.get(integer(priority), Severity.UNKNOWN),
        raw_severity=priority,
        message=message,
    )
