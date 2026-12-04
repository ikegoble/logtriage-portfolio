-- Latest high-impact incident reports.
SELECT id, created_at, source_type, severity, summary
FROM logtriage.incidents
WHERE severity IN ('high', 'critical')
ORDER BY created_at DESC, id DESC
LIMIT 20;

-- Recurring service and failure signals across separate incident reports.
WITH recurring_signals AS (
    SELECT i.source_type,
           CASE
               WHEN i.source_type = 'docker' THEN '(container alias is local to each report)'
               ELSE COALESCE(e.service, '(unavailable)')
           END AS service,
           e.event_id,
           e.match_reason,
           e.incident_id,
           e.event_time
    FROM logtriage.log_evidence AS e
    JOIN logtriage.incidents AS i ON i.id = e.incident_id
    WHERE e.match_reason IS NOT NULL
)
SELECT source_type, service, event_id, match_reason,
       count(DISTINCT incident_id) AS incident_count, max(event_time) AS last_event
FROM recurring_signals
GROUP BY source_type, service, event_id, match_reason
HAVING count(DISTINCT incident_id) > 1
ORDER BY incident_count DESC, last_event DESC NULLS LAST, source_type, service;

-- Windows failed logon evidence. Use the provider and the event ID together.
SELECT e.incident_id, e.evidence_id, e.event_time, e.message
FROM logtriage.log_evidence AS e
JOIN logtriage.incidents AS i ON i.id = e.incident_id
WHERE i.source_type = 'windows'
  AND e.service = 'Microsoft-Windows-Security-Auditing'
  AND e.event_id = 4625
ORDER BY e.event_time DESC NULLS LAST, e.incident_id DESC, e.evidence_id
LIMIT 50;

-- Evidence cited by each finding for one incident. Change the incident ID as needed.
SELECT f.position, f.description, e.evidence_id, e.event_time, e.message
FROM logtriage.findings AS f
JOIN logtriage.finding_evidence AS refs
  ON (refs.incident_id, refs.finding_position) = (f.incident_id, f.position)
JOIN logtriage.log_evidence AS e
  ON (e.incident_id, e.evidence_id) = (refs.incident_id, refs.evidence_id)
WHERE f.incident_id = 1 AND f.kind = 'likely_cause'
ORDER BY f.position, refs.reference_position;
