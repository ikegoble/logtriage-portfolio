"""Select likely failures and nearby evidence in original file order."""

import re
from dataclasses import dataclass

from src.models import LogEvent, Severity, SourceType

CONTEXT_ENTRIES = 2
MAX_RESULTS = 100
FAILURE_LEVELS = {
    Severity.WARNING, Severity.ERROR, Severity.CRITICAL, Severity.ALERT, Severity.EMERGENCY,
}
WINDOWS_EVENT_IDS = {
    "microsoft-windows-security-auditing": {4625},
    "service control manager": {7000, 7001, 7009, 7011, 7022, 7023, 7024, 7031, 7034},
    "microsoft-windows-dns-client": {1014},
    "microsoft-windows-dns-server-service": {4013},
    "dns": {4013},
    "microsoft-windows-activedirectory_domainservice": {2042},
}
MESSAGE_RULES = [
    (reason, re.compile(pattern, re.IGNORECASE))
    for reason, pattern in (
        ("authentication", r"\b(?:failed password|authentication failure|invalid credentials|"
         r"failed (?:login|logon|to log on)|invalid user|pam_authenticate failed)\b"),
        ("permission", r"\b(?:permission denied|access (?:is )?denied|operation not permitted)\b"),
        ("disk space", r"\b(?:no space left on device|disk (?:is )?full|disk quota exceeded|ENOSPC)\b"),
        ("connectivity", r"\b(?:connection (?:refused|reset|timed out)|"
         r"could not connect to (?:server|database)|database connection failed|network is unreachable|"
         r"no route to host|host is unreachable|ECONNREFUSED|ETIMEDOUT)\b"),
        ("DNS", r"\b(?:temporary failure in name resolution|name resolution[^\r\n]{0,120}timed out|"
         r"NXDOMAIN|SERVFAIL|EAI_AGAIN)\b"),
        ("service startup", r"\b(?:failed to start|startup (?:failed|failure)|"
         r"failed with result|emerg)\b"),
        ("port binding", r"\b(?:address already in use|port is already allocated|EADDRINUSE)\b"),
        ("missing environment variable", r"\b(?:missing (?:required )?environment variables?|"
         r"(?:required )?environment variable[^\r\n]{0,100}(?:not set|is required))\b"),
        ("out of memory", r"\b(?:out of memory|OOM(?:Killed|[ -]kill(?:ed|er)?)|MemoryError)\b"),
        ("process crash", r"\b(?:segmentation fault|unhandled exception|uncaught exception|"
         r"(?:terminated|exited) unexpectedly|core dumped)\b|\btraceback \(most recent call last\)"),
    )
]


@dataclass(frozen=True, slots=True)
class Evidence:
    event: LogEvent
    match_reason: str | None


def relevance_reason(event: LogEvent) -> str | None:
    if event.source_type == SourceType.WINDOWS and event.service:
        provider = event.service.strip().casefold()
        if event.event_id in WINDOWS_EVENT_IDS.get(provider, ()):
            return f"windows event ID {event.event_id}"
    if event.severity in FAILURE_LEVELS:
        return f"severity {event.severity}"
    if event.severity == Severity.UNKNOWN:
        for reason, pattern in MESSAGE_RULES:
            if pattern.search(event.message):
                return f"message indicates {reason}"
    return None


def select_evidence(events: list[LogEvent]) -> list[Evidence]:
    matches = {
        index: reason for index, event in enumerate(events)
        if (reason := relevance_reason(event)) is not None
    }
    anchors = list(matches)[:MAX_RESULTS]
    selected = set(anchors)
    for distance in range(1, CONTEXT_ENTRIES + 1):
        for index in anchors:
            for neighbor in (index - distance, index + distance):
                if len(selected) < MAX_RESULTS and 0 <= neighbor < len(events):
                    selected.add(neighbor)

    return [Evidence(events[index], matches.get(index)) for index in sorted(selected)]
