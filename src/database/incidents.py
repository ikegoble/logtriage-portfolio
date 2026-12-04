"""Write and query incidents, evidence, and findings in PostgreSQL."""

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from src.database.bundle import AnalysisBundle, canonical_bundle
from src.database.connection import StorageError, connect

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"


def init_database() -> None:
    try:
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
    except OSError:
        raise StorageError("Could not read sql/schema.sql.") from None
    with connect() as connection:
        connection.execute(schema)


def save_incident(bundle: AnalysisBundle) -> int:
    report = bundle.report
    fingerprint = sha256(canonical_bundle(bundle)).digest()
    with connect() as connection:
        row = connection.execute(
            """
            INSERT INTO logtriage.incidents (source_type, severity, model, summary, fingerprint)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (fingerprint) DO NOTHING
            RETURNING id
            """,
            (bundle.source_type, report["severity"], bundle.model, report["summary"], fingerprint),
        ).fetchone()
        if row is None:
            existing = connection.execute(
                "SELECT id FROM logtriage.incidents WHERE fingerprint = %s", (fingerprint,),
            ).fetchone()
            if existing is None:
                raise StorageError("Could not find the matching incident. Retry the save.")
            return existing["id"]
        incident_id = row["id"]

        with connection.cursor() as cursor:
            cursor.executemany(
                """
                INSERT INTO logtriage.log_evidence (
                    incident_id, evidence_id, event_time, hostname, service, severity, event_id,
                    match_reason, message
                ) VALUES (
                    %(incident_id)s, %(id)s, %(timestamp)s, %(hostname)s, %(service)s,
                    %(severity)s, %(event_id)s, %(match_reason)s, %(message)s
                )
                """,
                [{**record, "incident_id": incident_id} for record in bundle.evidence],
            )
            findings = [
                ("likely_cause", cause["description"], cause["evidence_ids"])
                for cause in report["likely_causes"]
            ]
            findings.extend(("recommendation", item, []) for item in report["recommendations"])
            findings.extend(("uncertainty", item, []) for item in report["uncertainties"])
            cursor.executemany(
                """
                INSERT INTO logtriage.findings (incident_id, position, kind, description)
                VALUES (%s, %s, %s, %s)
                """,
                [(incident_id, position, kind, text)
                 for position, (kind, text, _) in enumerate(findings, start=1)],
            )
            cursor.executemany(
                """
                INSERT INTO logtriage.finding_evidence
                    (incident_id, finding_position, reference_position, evidence_id)
                VALUES (%s, %s, %s, %s)
                """,
                [(incident_id, position, reference_position, evidence_id)
                 for position, (_, _, references) in enumerate(findings, start=1)
                 for reference_position, evidence_id in enumerate(references, start=1)],
            )
        return incident_id


def utc_iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value is not None else None


def list_incidents(
    *, source_type: str | None = None, severity: str | None = None,
    event_id: int | None = None, service: str | None = None,
    since: datetime | None = None, until: datetime | None = None,
    search: str | None = None, limit: int = 20, offset: int = 0,
) -> list[dict]:
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT i.id, i.created_at, i.source_type, i.severity, i.model, i.summary
            FROM logtriage.incidents AS i
            WHERE (%(source_type)s::text IS NULL OR i.source_type = %(source_type)s)
              AND (%(severity)s::text IS NULL OR i.severity = %(severity)s)
              AND (%(since)s::timestamptz IS NULL OR i.created_at >= %(since)s)
              AND (%(until)s::timestamptz IS NULL OR i.created_at < %(until)s)
              AND (
                  (%(event_id)s::bigint IS NULL AND %(service)s::text IS NULL)
                  OR EXISTS (
                      SELECT 1 FROM logtriage.log_evidence AS e
                      WHERE e.incident_id = i.id
                        AND (%(event_id)s IS NULL OR e.event_id = %(event_id)s)
                        AND (%(service)s IS NULL OR lower(e.service) = lower(%(service)s))
                  )
              )
              AND (
                  %(search)s::text IS NULL
                  OR strpos(lower(i.summary), lower(%(search)s)) > 0
                  OR EXISTS (
                      SELECT 1 FROM logtriage.findings AS f
                      WHERE f.incident_id = i.id AND strpos(lower(f.description), lower(%(search)s)) > 0
                  )
                  OR EXISTS (
                      SELECT 1 FROM logtriage.log_evidence AS e
                      WHERE e.incident_id = i.id AND strpos(lower(e.message), lower(%(search)s)) > 0
                  )
              )
            ORDER BY i.created_at DESC, i.id DESC
            LIMIT %(limit)s OFFSET %(offset)s
            """,
            {
                "source_type": source_type, "severity": severity, "event_id": event_id, "service": service,
                "since": since, "until": until, "search": search, "limit": limit, "offset": offset,
            },
        ).fetchall()
    return [{**row, "created_at": utc_iso(row["created_at"])} for row in rows]


def get_incident(incident_id: int) -> dict | None:
    with connect() as connection:
        # Use a single snapshot for the report and its child rows.
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        incident = connection.execute(
            """
            SELECT id, created_at, source_type, severity, model, summary
            FROM logtriage.incidents WHERE id = %s
            """,
            (incident_id,),
        ).fetchone()
        if incident is None:
            return None
        evidence = connection.execute(
            """
            SELECT evidence_id AS id, event_time AS timestamp, hostname, service, severity, event_id,
                   match_reason, message
            FROM logtriage.log_evidence WHERE incident_id = %s ORDER BY evidence_id
            """,
            (incident_id,),
        ).fetchall()
        findings = connection.execute(
            """
            SELECT f.kind, f.description,
                   array_agg(r.evidence_id ORDER BY r.reference_position)
                       FILTER (WHERE r.evidence_id IS NOT NULL) AS evidence_ids
            FROM logtriage.findings AS f
            LEFT JOIN logtriage.finding_evidence AS r
              ON (r.incident_id, r.finding_position) = (f.incident_id, f.position)
            WHERE f.incident_id = %s
            GROUP BY f.incident_id, f.position
            ORDER BY f.position
            """,
            (incident_id,),
        ).fetchall()

    return {
        "status": "analyzed",
        "incident_id": incident_id,
        "created_at": utc_iso(incident["created_at"]),
        "model": incident["model"],
        "evidence": [
            {**row, "source_type": incident["source_type"], "timestamp": utc_iso(row["timestamp"])}
            for row in evidence
        ],
        "report": {
            "summary": incident["summary"],
            "severity": incident["severity"],
            "likely_causes": [
                {"description": row["description"], "evidence_ids": row["evidence_ids"] or []}
                for row in findings if row["kind"] == "likely_cause"
            ],
            "recommendations": [row["description"] for row in findings if row["kind"] == "recommendation"],
            "uncertainties": [row["description"] for row in findings if row["kind"] == "uncertainty"],
        },
    }
