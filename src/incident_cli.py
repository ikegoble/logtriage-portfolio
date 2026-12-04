"""CLI commands for storing and reviewing incident history."""

import argparse
import json
import sys
from datetime import UTC, date, datetime, time
from pathlib import Path

from src.analysis.gemini import INCIDENT_SEVERITIES
from src.cli_output import preview, print_report, terminal_text
from src.database.bundle import MAX_BIGINT, load_bundle
from src.database.connection import StorageError
from src.database.incidents import get_incident, init_database, list_incidents, save_incident
from src.models import SourceType


def history_time(value: str) -> datetime:
    """Interpret bare dates as UTC midnight."""
    try:
        if len(value) == 10:
            return datetime.combine(date.fromisoformat(value), time.min, tzinfo=UTC)
        timestamp = datetime.fromisoformat(value)
        if timestamp.tzinfo is not None:
            return timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        pass
    raise argparse.ArgumentTypeError("Use YYYY-MM-DD or an ISO timestamp with a timezone.")


def search_term(value: str) -> str:
    value = value.strip()
    if not value:
        raise argparse.ArgumentTypeError("Enter a nonempty search value.")
    return value


def incident_commands(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="incident_action", required=True)
    actions.add_parser("init", help="Initialize the PostgreSQL schema.")
    save = actions.add_parser("save", help="Save a completed JSON analysis.")
    save.add_argument("--file", type=Path, required=True, help="Completed analysis JSON to import.")
    save.add_argument("--json", action="store_true", help="Write the incident ID as JSON.")
    history = actions.add_parser(
        "list", help="List and filter saved incidents.",
        description="Filter by when reports were saved. Dates use UTC and timestamps need a timezone.",
    )
    history.add_argument("--source", choices=list(SourceType), type=SourceType)
    history.add_argument("--severity", choices=INCIDENT_SEVERITIES, help="Filter by report severity.")
    history.add_argument("--event-id", type=int, help="Require a matching event ID in the evidence.")
    history.add_argument("--service", type=search_term, help="Match the evidence service or provider by name.")
    history.add_argument("--since", type=history_time, help="Include reports saved at or after this time.")
    history.add_argument("--until", type=history_time, help="Include reports saved before this time.")
    history.add_argument(
        "--search", type=search_term, help="Find literal text in summaries, findings, or evidence messages.",
    )
    history.add_argument("--limit", type=int, default=20, help="Maximum results (1 to 100).")
    history.add_argument("--offset", type=int, default=0, help="Skip this many matching incidents.")
    history.add_argument("--json", action="store_true", help="Write rows as JSON.")
    show = actions.add_parser("show", help="Show a saved report and its cited evidence.")
    show.add_argument("incident_id", type=int, help="ID shown by incidents save or incidents list.")
    show.add_argument("--json", action="store_true", help="Write the complete report and evidence as JSON.")


def print_incident_list(args: argparse.Namespace) -> None:
    if not 1 <= args.limit <= 100:
        raise StorageError("--limit must be between 1 and 100.")
    if not 0 <= args.offset <= MAX_BIGINT:
        raise StorageError("--offset must be a nonnegative PostgreSQL bigint.")
    if args.event_id is not None and not -MAX_BIGINT - 1 <= args.event_id <= MAX_BIGINT:
        raise StorageError("--event-id is outside the PostgreSQL bigint range.")
    if args.since is not None and args.until is not None and args.since >= args.until:
        raise StorageError("--since must be earlier than --until.")

    rows = list_incidents(
        source_type=args.source, severity=args.severity, event_id=args.event_id,
        service=args.service, since=args.since, until=args.until, search=args.search,
        limit=args.limit, offset=args.offset,
    )
    if args.json:
        print(json.dumps(rows, indent=2))
    elif not rows:
        print("No saved incidents matched.")
    else:
        for row in rows:
            summary = preview(row["summary"], 160)
            print(terminal_text(
                f"{row['id']} | {row['created_at']} | {row['source_type']} | "
                f"{row['severity']} | {summary}"
            ))


def print_incident_detail(incident_id: int, *, as_json: bool) -> None:
    if not 1 <= incident_id <= MAX_BIGINT:
        raise StorageError("Supply a positive incident ID shown by incidents list.")
    incident = get_incident(incident_id)
    if incident is None:
        raise StorageError(f"Incident {incident_id} was not found.")
    if as_json:
        print(json.dumps(incident, indent=2))
        return

    print(terminal_text(
        f"Incident {incident_id} | {incident['created_at']} | {incident['model']}"
    ))
    print_report(incident["report"])
    print("\nEvidence")
    for record in incident["evidence"]:
        fields = [
            str(record["id"]), record["timestamp"] or "time unavailable",
            record["source_type"], record["severity"], record["match_reason"] or "context",
        ]
        fields.extend(
            f"{label}={record[key]}"
            for label, key in (("host", "hostname"), ("service", "service"), ("event ID", "event_id"))
            if record[key] is not None
        )
        print(terminal_text(" | ".join(fields)))
        print("  " + terminal_text(record["message"]))


def run_incident_command(args: argparse.Namespace) -> int:
    try:
        if args.incident_action == "init":
            init_database()
            print("PostgreSQL schema is ready.")
        elif args.incident_action == "save":
            incident_id = save_incident(load_bundle(args.file))
            if args.json:
                print(json.dumps({"incident_id": incident_id}))
            else:
                print(f"Saved as incident {incident_id}.")
        elif args.incident_action == "list":
            print_incident_list(args)
        else:
            print_incident_detail(args.incident_id, as_json=args.json)
    except StorageError as exc:
        print(f"Incident storage error. {exc}", file=sys.stderr)
        return 2
    return 0
