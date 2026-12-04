"""Read bounded, local log exports and account for rejected records."""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from functools import partial
from io import StringIO
from pathlib import Path

from src.models import LogEvent, SourceType
from src.parsers import docker, linux, windows

MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_RECORDS = 20_000


class InputError(ValueError):
    """An export could not be read in a supported format."""


@dataclass(slots=True)
class ParseResult:
    events: list[LogEvent]
    malformed_count: int = 0
    record_limit_reached: bool = False


def windows_records(text: str) -> Iterable[object]:
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError) as exc:
        detail = ""
        if isinstance(exc, json.JSONDecodeError):
            detail = f" at line {exc.lineno}, column {exc.colno}"
        raise InputError(f"Invalid Windows JSON{detail}.") from exc

    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        return [payload]
    raise InputError("Windows JSON must contain an event object or an array of events.")


def parse_file(
    path: Path, source: SourceType, *, container_name: str | None = None,
) -> ParseResult:
    with path.open("rb") as export:
        data = export.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Export exceeds the {MAX_INPUT_BYTES:,}-byte input limit.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError("Export must be UTF-8. A UTF-8 byte order mark is accepted.") from exc

    if source == SourceType.WINDOWS:
        records = windows_records(text)
        parse_record = windows.parse_record
    else:
        records = (
            line.removesuffix("\n").removesuffix("\r")
            for line in StringIO(text, newline="\n") if line.strip()
        )
        parse_record = (
            linux.parse_line if source == SourceType.LINUX
            else partial(docker.parse_line, container_name=container_name)
        )

    result = ParseResult(events=[])
    for index, record in enumerate(records):
        if index == MAX_RECORDS:
            result.record_limit_reached = True
            break
        try:
            event = parse_record(record)
        except (ValueError, RecursionError):
            event = None
        if event is None:
            result.malformed_count += 1
        else:
            result.events.append(event)
    return result
