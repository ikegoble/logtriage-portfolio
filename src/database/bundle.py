"""Validate the analysis JSON used by both live and offline saves."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from src.analysis.gemini import MODEL_ID, GeminiError, decode_json, validate_report
from src.analysis.redaction import MAX_EVIDENCE, MAX_LABEL_CHARS, MAX_MESSAGE_CHARS
from src.database.connection import StorageError
from src.models import Severity, SourceType

MAX_BUNDLE_BYTES = 1_048_576
MAX_BIGINT = 2**63 - 1
EVIDENCE_FIELDS = {
    "id", "source_type", "timestamp", "hostname", "service",
    "severity", "event_id", "match_reason", "message",
}


@dataclass(frozen=True, slots=True)
class AnalysisBundle:
    model: str
    source_type: str
    evidence: list[dict]
    report: dict


def storable_text(value: object, limit: int) -> bool:
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def normalize_timestamp(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and len(value) <= 64:
        try:
            timestamp = datetime.fromisoformat(value)
            if timestamp.tzinfo is not None:
                return timestamp.astimezone(UTC).isoformat()
        except (ValueError, OverflowError):
            pass
    raise StorageError("Analysis evidence contains an invalid timestamp.")


def validate_bundle(payload: object) -> AnalysisBundle:
    if not isinstance(payload, dict) or payload.get("status") != "analyzed":
        raise StorageError("Use a completed analysis from analyze --send --json.")
    model = payload.get("model")
    if not isinstance(model, str) or not MODEL_ID.fullmatch(model):
        raise StorageError("Analysis contains an invalid Gemini model ID.")
    records = payload.get("evidence")
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_EVIDENCE:
        raise StorageError(f"Analysis must include between 1 and {MAX_EVIDENCE} evidence records.")

    sources = set()
    evidence = []
    for position, record in enumerate(records, start=1):
        if (
            not isinstance(record, dict) or record.keys() != EVIDENCE_FIELDS
            or type(record["id"]) is not int or record["id"] != position
            or record["source_type"] not in tuple(SourceType)
            or record["severity"] not in tuple(Severity)
        ):
            raise StorageError("Analysis contains an invalid evidence record.")
        event_id = record["event_id"]
        if event_id is not None and (type(event_id) is not int or not -MAX_BIGINT - 1 <= event_id <= MAX_BIGINT):
            raise StorageError("Analysis evidence contains an invalid event ID.")
        for field in ("hostname", "service", "match_reason"):
            value = record[field]
            if value is not None and not storable_text(value, MAX_LABEL_CHARS):
                raise StorageError("Analysis evidence contains invalid metadata.")
        if not storable_text(record["message"], MAX_MESSAGE_CHARS):
            raise StorageError("Analysis evidence contains an invalid message.")
        sources.add(record["source_type"])
        evidence.append({**record, "timestamp": normalize_timestamp(record["timestamp"])})

    if len(sources) != 1:
        raise StorageError("Save reports from one log source at a time.")
    if not any(record["match_reason"] for record in evidence):
        raise StorageError("Analysis must include at least one matched evidence record.")

    try:
        report = validate_report(payload.get("report"), set(range(1, len(evidence) + 1)))
    except GeminiError as exc:
        raise StorageError(str(exc)) from None
    report_text = (
        report["summary"], *report["recommendations"], *report["uncertainties"],
        *(cause["description"] for cause in report["likely_causes"]),
    )
    if any(not storable_text(value, len(value)) for value in report_text):
        raise StorageError("Analysis report contains text that PostgreSQL cannot store.")
    return AnalysisBundle(model, sources.pop(), evidence, report)


def load_bundle(path: Path) -> AnalysisBundle:
    try:
        with path.open("rb") as export:
            contents = export.read(MAX_BUNDLE_BYTES + 1)
    except OSError:
        raise StorageError("Could not read the analysis file.") from None
    if len(contents) > MAX_BUNDLE_BYTES:
        raise StorageError("Analysis file exceeds the 1 MiB input limit.")
    try:
        payload = decode_json(contents, "Analysis file is not valid JSON.")
    except GeminiError as exc:
        raise StorageError(str(exc)) from None
    return validate_bundle(payload)


def canonical_bundle(bundle: AnalysisBundle) -> bytes:
    return json.dumps(
        {"model": bundle.model, "evidence": bundle.evidence, "report": bundle.report},
        sort_keys=True, separators=(",", ":"),
    ).encode("ascii")
