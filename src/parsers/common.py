"""Convert source fields without inventing missing values."""

from datetime import UTC, datetime, timedelta

from src.models import Severity

UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
LEVEL_NAMES = {
    **{severity.value: severity for severity in Severity},
    "emerg": Severity.EMERGENCY,
    "crit": Severity.CRITICAL,
    "fatal": Severity.CRITICAL,
    "err": Severity.ERROR,
    "warn": Severity.WARNING,
    "information": Severity.INFO,
    "informational": Severity.INFO,
    "verbose": Severity.DEBUG,
    "trace": Severity.DEBUG,
}


def optional_text(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def integer(value: object) -> int | None:
    if type(value) is int:
        return value
    if isinstance(value, str):
        digits = value.strip().removeprefix("-")
        if digits.isascii() and digits.isdecimal() and len(digits) <= 20:
            return int(value)
    return None


def original_level(value: object) -> int | str | None:
    if type(value) is int:
        return value
    return optional_text(value)


def named_severity(value: object) -> Severity:
    name = optional_text(value)
    return LEVEL_NAMES.get(name.strip().lower(), Severity.UNKNOWN) if name else Severity.UNKNOWN


def iso_timestamp(value: object) -> datetime | None:
    timestamp = optional_text(value)
    if timestamp is None:
        return None
    try:
        parsed = datetime.fromisoformat(timestamp)
        return parsed.astimezone(UTC) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def epoch_timestamp(value: object, *, microseconds_per_unit: int) -> datetime | None:
    count = integer(value)
    if count is None:
        return None
    try:
        return UNIX_EPOCH + timedelta(microseconds=count * microseconds_per_unit)
    except OverflowError:
        return None
