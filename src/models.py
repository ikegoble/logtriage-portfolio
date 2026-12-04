"""Shared representation for log records from different systems."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class SourceType(StrEnum):
    LINUX = "linux"
    WINDOWS = "windows"
    DOCKER = "docker"


class Severity(StrEnum):
    EMERGENCY = "emergency"
    ALERT = "alert"
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    NOTICE = "notice"
    INFO = "info"
    DEBUG = "debug"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class LogEvent:
    source_type: SourceType
    message: str
    timestamp: datetime | None = None
    hostname: str | None = None
    service: str | None = None
    severity: Severity = Severity.UNKNOWN
    event_id: int | None = None
    raw_severity: int | str | None = None
    level_display_name: str | None = None
    log_name: str | None = None
    stream: str | None = None
