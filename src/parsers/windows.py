"""Normalize Windows Event Log records exported with Get-WinEvent."""

import re

from src.models import LogEvent, Severity, SourceType
from src.parsers.common import (
    epoch_timestamp, integer, iso_timestamp, named_severity, optional_text, original_level,
)

WINDOWS_LEVELS = {
    0: Severity.UNKNOWN,  # LogAlways does not indicate a severity.
    1: Severity.CRITICAL,
    2: Severity.ERROR,
    3: Severity.WARNING,
    4: Severity.INFO,
    5: Severity.DEBUG,
}
LEGACY_DATE = re.compile(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/")


def parse_record(record: object) -> LogEvent | None:
    if not isinstance(record, dict):
        return None
    event_id = integer(record.get("Id"))
    message = record.get("Message")
    if event_id is None and not isinstance(message, str):
        return None

    time_created = optional_text(record.get("TimeCreated"))
    legacy_date = LEGACY_DATE.fullmatch(time_created) if time_created else None
    timestamp = (
        epoch_timestamp(legacy_date[1], microseconds_per_unit=1_000)
        if legacy_date else iso_timestamp(time_created)
    )
    raw_level = original_level(record.get("Level"))
    display_level = optional_text(record.get("LevelDisplayName"))
    severity = WINDOWS_LEVELS.get(integer(raw_level))
    if severity is None:
        severity = named_severity(raw_level)
        if severity is Severity.UNKNOWN:
            severity = named_severity(display_level)

    return LogEvent(
        source_type=SourceType.WINDOWS,
        timestamp=timestamp,
        hostname=optional_text(record.get("MachineName")),
        service=optional_text(record.get("ProviderName")),
        severity=severity,
        raw_severity=raw_level,
        level_display_name=display_level,
        event_id=event_id,
        log_name=optional_text(record.get("LogName")),
        message=message if isinstance(message, str) else "",
    )
