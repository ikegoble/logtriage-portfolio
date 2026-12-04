CREATE SCHEMA IF NOT EXISTS logtriage;

CREATE TABLE IF NOT EXISTS logtriage.incidents (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    source_type text NOT NULL CHECK (source_type IN ('linux', 'windows', 'docker')),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical', 'unknown')),
    model text NOT NULL,
    summary text NOT NULL,
    fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(fingerprint) = 32)
);

CREATE TABLE IF NOT EXISTS logtriage.log_evidence (
    incident_id bigint NOT NULL REFERENCES logtriage.incidents (id) ON DELETE CASCADE,
    evidence_id integer NOT NULL CHECK (evidence_id > 0),
    event_time timestamptz,
    hostname text,
    service text,
    severity text NOT NULL CHECK (severity IN (
        'emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug', 'unknown'
    )),
    event_id bigint,
    match_reason text,
    message text NOT NULL,
    PRIMARY KEY (incident_id, evidence_id)
);

CREATE TABLE IF NOT EXISTS logtriage.findings (
    incident_id bigint NOT NULL REFERENCES logtriage.incidents (id) ON DELETE CASCADE,
    position integer NOT NULL CHECK (position > 0),
    kind text NOT NULL CHECK (kind IN ('likely_cause', 'recommendation', 'uncertainty')),
    description text NOT NULL,
    PRIMARY KEY (incident_id, position)
);

CREATE TABLE IF NOT EXISTS logtriage.finding_evidence (
    incident_id bigint NOT NULL,
    finding_position integer NOT NULL,
    reference_position integer NOT NULL CHECK (reference_position > 0),
    evidence_id integer NOT NULL,
    PRIMARY KEY (incident_id, finding_position, reference_position),
    UNIQUE (incident_id, finding_position, evidence_id),
    FOREIGN KEY (incident_id, finding_position)
        REFERENCES logtriage.findings (incident_id, position) ON DELETE CASCADE,
    FOREIGN KEY (incident_id, evidence_id)
        REFERENCES logtriage.log_evidence (incident_id, evidence_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS incidents_history_idx
    ON logtriage.incidents (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS incidents_source_severity_idx
    ON logtriage.incidents (source_type, severity, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS evidence_event_id_idx
    ON logtriage.log_evidence (event_id, incident_id) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS finding_evidence_evidence_idx
    ON logtriage.finding_evidence (incident_id, evidence_id);
