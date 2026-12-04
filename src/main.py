"""Parse logs, analyze redacted evidence, and manage incident history."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from src.analysis.gemini import GeminiError, analyze_with_gemini
from src.analysis.redaction import prepare_evidence
from src.cli_output import MAX_MESSAGE_CHARS, MAX_METADATA_CHARS, preview, print_report, terminal_text
from src.database.bundle import validate_bundle
from src.database.connection import StorageError
from src.database.incidents import save_incident
from src.filtering import Evidence, select_evidence
from src.incident_cli import incident_commands, run_incident_command
from src.ingest import InputError, ParseResult, parse_file
from src.models import SourceType


def print_results(result: ParseResult, evidence: list[Evidence], *, as_json: bool) -> None:
    if as_json:
        entries = []
        for item in evidence:
            event = item.event
            entry = asdict(event)
            for field, value in entry.items():
                if isinstance(value, str):
                    limit = MAX_MESSAGE_CHARS if field == "message" else MAX_METADATA_CHARS
                    entry[field] = preview(value, limit)
            entry["timestamp"] = event.timestamp.isoformat() if event.timestamp else None
            entry["match_reason"] = item.match_reason
            entries.append(entry)
        print(json.dumps({
            "parsed_count": len(result.events),
            "malformed_count": result.malformed_count,
            "record_limit_reached": result.record_limit_reached,
            "selected_count": len(evidence),
            "events": entries,
        }, indent=2))
        return

    print(f"Parsed {len(result.events)} entries. Selected {len(evidence)} for triage.")
    for item in evidence:
        event = item.event
        timestamp = event.timestamp.isoformat() if event.timestamp else "time unavailable"
        fields = [timestamp, str(event.source_type), str(event.severity), item.match_reason or "context"]
        fields.extend(
            f"{name}={preview(str(value), MAX_METADATA_CHARS)}"
            for name, value in (
                ("host", event.hostname), ("service", event.service), ("id", event.event_id),
                ("raw level", event.raw_severity), ("level name", event.level_display_name),
                ("log", event.log_name), ("stream", event.stream),
            ) if value is not None
        )
        print(terminal_text(" | ".join(fields)))
        print("  " + terminal_text(preview(event.message, MAX_MESSAGE_CHARS)))


def analyze(evidence: list[Evidence], *, send: bool, as_json: bool, save: bool = False) -> int:
    records = prepare_evidence(evidence)
    output = {"status": "preview" if records else "no_evidence", "evidence": records}
    status = 0
    if send and records:
        try:
            model, report = analyze_with_gemini(records)
        except GeminiError as exc:
            print(f"Could not analyze export. {exc}", file=sys.stderr)
            return 2
        output.update(status="analyzed", model=model, report=report)
        if save:
            try:
                output["incident_id"] = save_incident(validate_bundle(output))
            except StorageError as exc:
                print(f"Could not save incident. {exc} The analysis is in the output.", file=sys.stderr)
                status = 2

    if as_json:
        print(json.dumps(output, indent=2))
    elif not records:
        print("No relevant evidence found.")
    elif output["status"] == "preview":
        print(f"Local preview of {len(records)} redacted evidence records.")
        if len(records) < len(evidence):
            print(f"Evidence capped at {len(records)} of {len(evidence)} selected records.")
        print(json.dumps({"evidence": records}, indent=2))
    else:
        print(f"Gemini analysis of {len(records)} evidence records ({model})")
        if "incident_id" in output:
            print(f"Saved as incident {output['incident_id']}.")
        print_report(report)
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.main",
        description=__doc__,
        epilog=(
            "Examples\n"
            "  python -m src.main parse --source linux --file sample_logs/linux/system.jsonl\n"
            "  python -m src.main analyze --source linux --file sample_logs/linux/system.jsonl --json\n"
            "  python -m src.main incidents list --source windows --event-id 4625"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--source", required=True, type=SourceType, choices=list(SourceType), help="Log source.")
    common.add_argument("--file", required=True, type=Path, help="Path to the exported log file.")
    common.add_argument("--container", help="Container name for Docker log exports.")
    common.add_argument("--json", action="store_true", help="Write a JSON result to stdout.")
    subcommands.add_parser("parse", parents=[common], help="Parse and filter a local export.")
    analysis = subcommands.add_parser(
        "analyze", parents=[common], help="Preview redacted evidence or request Gemini analysis.",
        description="Preview redacted evidence locally. Use --send to submit it to Gemini.",
    )
    analysis.add_argument("--send", action="store_true", help="Send redacted evidence to Gemini.")
    analysis.add_argument("--save", action="store_true", help="Save a report to PostgreSQL. Requires --send.")
    incident_commands(subcommands.add_parser("incidents", help="Manage PostgreSQL incident history."))
    args = parser.parse_args(argv)
    if args.command == "incidents":
        return run_incident_command(args)
    if args.command == "analyze" and args.save and not args.send:
        analysis.error("--save requires --send.")
    if args.container is not None and args.source != SourceType.DOCKER:
        parser.error("--container is only available for Docker logs.")

    try:
        result = parse_file(args.file, args.source, container_name=args.container)
    except (OSError, InputError) as exc:
        print(f"Could not parse export. {terminal_text(str(exc))}", file=sys.stderr)
        return 2
    if result.malformed_count:
        print(f"Skipped {result.malformed_count} malformed entries.", file=sys.stderr)
    if result.record_limit_reached:
        print("Stopped at the input record limit.", file=sys.stderr)
    evidence = select_evidence(result.events)
    if args.command == "analyze":
        status = analyze(evidence, send=args.send, as_json=args.json, save=args.save)
        return 2 if result.malformed_count and not result.events else status
    print_results(result, evidence, as_json=args.json)
    return 2 if result.malformed_count and not result.events else 0


if __name__ == "__main__":
    raise SystemExit(main())
