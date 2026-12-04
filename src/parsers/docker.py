"""Parse docker logs --timestamps and detached json-file exports."""

import json
import re

from src.models import LogEvent, Severity, SourceType
from src.parsers.common import iso_timestamp, named_severity, optional_text

TIMESTAMP_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}T")
LEVEL_PREFIX = re.compile(
    r"^\s*(?:\[(?P<bracketed>[A-Za-z]+)\]|"
    r"(?i:level)=(?P<keyed>[A-Za-z]+)\b|(?P<label>[A-Za-z]+):|(?P<plain>[A-Z]+)(?=\s|$))"
)
POSTGRES_LEVEL_PREFIX = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? "
    r"(?:[A-Za-z]{1,8}|[+-]\d{2}(?::?\d{2})?) \[\d+\] (?P<level>[A-Z][A-Z0-9]*):"
)
POSTGRES_LEVELS = {
    **{f"DEBUG{level}": Severity.DEBUG for level in range(1, 6)},
    "DEBUG": Severity.DEBUG,
    "INFO": Severity.INFO,
    "NOTICE": Severity.NOTICE,
    "LOG": Severity.INFO,
    "WARNING": Severity.WARNING,
    "ERROR": Severity.ERROR,
    "FATAL": Severity.CRITICAL,
    "PANIC": Severity.EMERGENCY,
}


def message_level(message: str) -> str | None:
    match = LEVEL_PREFIX.match(message)
    if match:
        level = match["bracketed"] or match["keyed"] or match["label"] or match["plain"]
        if named_severity(level) is not Severity.UNKNOWN:
            return level
    if message.lstrip().startswith("{"):
        try:
            payload = json.loads(message)
        except (ValueError, RecursionError):
            return None
        if isinstance(payload, dict):
            for field in ("level", "severity"):
                level = optional_text(payload.get(field))
                if level:
                    return level
    return None


def parse_line(line: str, *, container_name: str | None = None) -> LogEvent | None:
    timestamp = None
    stream = None
    message = line
    if line.lstrip().startswith("{"):
        record = json.loads(line)
        message = record.get("log")
        if not isinstance(message, str):
            return None
        timestamp = iso_timestamp(record.get("time"))
        stream = optional_text(record.get("stream"))
        container_name = container_name or optional_text(record.get("container_name"))
        message = message.removesuffix("\n").removesuffix("\r")
    elif TIMESTAMP_PREFIX.match(line):
        prefix, _, message = line.partition(" ")
        timestamp = iso_timestamp(prefix)
        if timestamp is None:
            return None

    postgres = POSTGRES_LEVEL_PREFIX.match(message)
    if postgres and postgres["level"] in POSTGRES_LEVELS:
        raw_level = postgres["level"]
        severity = POSTGRES_LEVELS[raw_level]
    else:
        raw_level = message_level(message)
        severity = named_severity(raw_level)
    return LogEvent(
        source_type=SourceType.DOCKER,
        timestamp=timestamp,
        service=container_name,
        severity=severity,
        raw_severity=raw_level,
        stream=stream,
        message=message,
    )
