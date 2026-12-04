"""Build the allowlisted, redacted evidence sent for analysis."""

import ipaddress
import json
import re

from src.filtering import Evidence
from src.models import SourceType

MAX_EVIDENCE = 30
MAX_MESSAGE_CHARS = 600
MAX_LABEL_CHARS = 128
MAX_REDACTION_CHARS = 8_000

TERMINAL_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ud800-\udfff\ufeff]")
PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
URL = re.compile(r"""(?i)\b[a-z][a-z0-9+.-]{1,24}://[^\s<>"']+""")
TOKEN = re.compile(
    r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+|"
    r"(?<![\w-])(?:AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"(?:xox[baprs]-|xapp-|glpat-|npm_|(?:sk|rk)_(?:live|test)_)[A-Za-z0-9_-]{8,}|"
    r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|"
    r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?![\w-])",
    re.IGNORECASE,
)
ENCODED_SECRET = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/]{48,}={0,2}(?![\w+/=-])")
CREDENTIAL_MARKER = re.compile(
    r"""(?ix)(?<![\w.-])(?:
        --(?P<flag>[a-z][\w.-]*)(?:[ \t]*=[ \t]*|[ \t]+)
        |
        (?:\\?["'])?
        (?P<field>(?:
            (?:api|access|account|client|private|secret|signing|session)[ \t]+(?:key|id|token|secret|password)
            |connection[ \t]+string
            |[a-z][\w.-]*
        ))
        (?:\\?["'])?[ \t]*[:=][ \t]*
    )"""
)
CREDENTIAL_SUFFIXES = (
    "password", "passwords", "passwd", "pwd", "passphrase", "token", "tokens", "secret",
    "apikey", "privatekey", "clientkey", "accountkey", "accesskey", "accesskeyid",
    "secretkey", "signingkey", "encryptionkey", "databaseurl", "connectionstring",
    "credential", "credentials", "sessionid", "sharedaccesssignature", "authorization", "cookie",
)
CREDENTIAL_NAMES = {"pass", "bindpw", "dbpass", "sig"}
QUOTED_VALUE = re.compile(r"""(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')""")
UNQUOTED_VALUE = re.compile(r"(?:\\[\s\S]|[^\s\\])+")
BRACED_DSN_VALUE = re.compile(r"\{(?:\}\}|[^}])*\}(?=;|\s|$)")
HEADER_VALUE = re.compile(r"[^\r\n]*(?:(?:\r\n|\r|\n)[ \t]+[^\r\n]*)*")
JSON_DECODER = json.JSONDecoder()
EMAIL = re.compile(r"[\w.!#$%&'*+/=?^_{}|~-]+@(?:[\w-]+\.)*[\w-]+")
ACCOUNT = re.compile(
    r"""(?ix)(?P<label>\b(?:account[ _-]name|(?:target|subject)?user[ _-]?name|"""
    r"""[re]?user|login)\s*["']?\s*[:=]\s*"""
    r"""|\b(?:failed\s+password|accepted\s+(?:password|publickey))\s+for\s+(?:invalid\s+user\s+)?"""
    r"""|\binvalid\s+user\s+|\blogon\s+attempt\s+rejected\s+for\s+"""
    r"""|/(?:home|users)/|\\{1,2}users\\{1,2})"""
    r"""(?P<value>"[^"\r\n]*"|'[^'\r\n]*'|[\w.@$-]+(?:\\{1,2}[\w.@$-]+)?)"""
)
DOMAIN_ACCOUNT = re.compile(r"(?<![\w\\:/])[\w.-]+\\{1,2}[\w.$-]+(?![\w\\])")
SID = re.compile(r"(?i)\bS-1-(?:[0-9]+-)+[0-9]+\b")
MAC = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![\w:])")
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\w|\.[0-9])")
IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9a-fA-F:.]{2,46}(?!\w|:|\.[0-9])")
DNS_NAME = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?![\w-])")
DNS_CONTEXT = re.compile(
    r"""(?ix)(?P<label>\b(?:r?host(?:name)?|machine(?:name)?|computer(?:[ _-]name)?|"""
    r"""account[ _-]domain)\s*["']?\s*[:=]\s*"""
    r"""|\bname\s+resolution\s+for\s+)"""
    r"""(?P<value>"[^"\r\n]+"|'[^'\r\n]+'|[\w-]+(?:\.[\w-]+)*)"""
)
FILE_OR_UNIT_SUFFIXES = {
    "service", "scope", "socket", "timer", "slice", "target", "mount", "path",
    "conf", "cfg", "ini", "yaml", "yml", "json", "log", "sh", "exe", "dll", "py",
}


def credential_value_end(text: str, start: int, name: str) -> int:
    if start == len(text):
        return start
    if text.startswith("-----BEGIN ", start):
        pem = PRIVATE_KEY.match(text, start)
        if pem:
            return pem.end()
    delimiter = text[start:start + 2]
    if delimiter in {r'\"', r"\'"}:
        closing = re.search(rf"(?<!\\){re.escape(delimiter)}", text[start + 2:])
        return start + 2 + closing.end() if closing else len(text)
    if text[start] in "\"'":
        quoted = QUOTED_VALUE.match(text, start)
        return quoted.end() if quoted else len(text)
    if text[start] in "[{":
        try:
            return JSON_DECODER.raw_decode(text, start)[1]
        except (ValueError, RecursionError):
            # ODBC connection strings use braces and double embedded closing braces.
            if name.endswith(("password", "passwd", "pwd")):
                braced = BRACED_DSN_VALUE.match(text, start)
                if braced:
                    return braced.end()
            return len(text)
    if name.endswith(("authorization", "cookie")) or text[start] in "\r\n|>":
        return HEADER_VALUE.match(text, start).end()
    value = UNQUOTED_VALUE.match(text, start)
    return value.end() if value else len(text)


def redact_credentials(text: str) -> str:
    pieces = []
    start = 0
    for marker in CREDENTIAL_MARKER.finditer(text):
        if marker.start() < start:
            continue
        label = marker["flag"] or marker["field"]
        name = re.sub(r"[\s._-]+", "", label).lower()
        if name in CREDENTIAL_NAMES or name.endswith(CREDENTIAL_SUFFIXES):
            pieces.extend((text[start:marker.start()], "[SECRET]"))
            start = credential_value_end(text, marker.end(), name)
    pieces.append(text[start:])
    return "".join(pieces)


class Redactor:
    """Use per-request aliases to preserve relationships between records."""

    def __init__(self, evidence: list[Evidence]):
        self.aliases: dict[tuple[str, str], str] = {}
        self.counts: dict[str, int] = {}
        labels = {
            label
            for item in evidence
            for label in (
                self.clean_label(item.event.hostname),
                self.clean_label(item.event.service) if item.event.source_type == SourceType.DOCKER else None,
            )
            if label
        }
        alternatives = "|".join(re.escape(label) for label in sorted(labels, key=lambda v: (-len(v), v)))
        self.known_hosts = (
            re.compile(rf"(?<![\w.-])(?:{alternatives})(?![\w-]|\.[\w-])", re.IGNORECASE)
            if alternatives else None
        )

    @staticmethod
    def clean_label(value: str | None) -> str | None:
        if not value or len(value) > MAX_LABEL_CHARS:
            return None
        return CONTROLS.sub("", TERMINAL_ESCAPE.sub("", value)).strip() or None

    def alias(self, kind: str, value: str) -> str:
        key = (kind, value.casefold())
        if key not in self.aliases:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.aliases[key] = f"[{kind}_{self.counts[kind]}]"
        return self.aliases[key]

    def host(self, value: str) -> str:
        value = value.rstrip(".")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return self.alias("HOST", value)
        return self.alias("IP", str(address))

    def address_match(self, match: re.Match) -> str:
        value = match[0].rstrip(".")
        if value.count(":") < 2 and value.count(".") != 3:
            return match[0]
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return match[0]
        return self.alias("IP", str(address)) + match[0][len(value):]

    def dns_match(self, match: re.Match) -> str:
        value = match[0]
        if value.rsplit(".", 1)[1].lower() in FILE_OR_UNIT_SUFFIXES:
            return value
        return self.host(value)

    def redact(self, text: str, limit: int) -> str:
        if len(text) > MAX_REDACTION_CHARS:
            return "[LONG FIELD OMITTED]"
        text = CONTROLS.sub("", TERMINAL_ESCAPE.sub("", text))
        text = redact_credentials(text)
        text = PRIVATE_KEY.sub("[SECRET]", text)
        text = URL.sub("[URL]", text)
        text = TOKEN.sub("[SECRET]", text)
        text = ENCODED_SECRET.sub("[OPAQUE VALUE]", text)
        text = ACCOUNT.sub(
            lambda m: m["label"] + self.alias("USER", m["value"].strip("\"'").rstrip(".")), text,
        )
        text = EMAIL.sub(lambda m: self.alias("EMAIL", m[0]), text)
        text = DOMAIN_ACCOUNT.sub(lambda m: self.alias("USER", m[0]), text)
        text = SID.sub(lambda m: self.alias("SID", m[0]), text)
        text = MAC.sub(lambda m: self.alias("MAC", m[0].replace("-", ":")), text)
        if self.known_hosts:
            text = self.known_hosts.sub(lambda m: self.host(m[0]), text)
        text = IPV6_CANDIDATE.sub(self.address_match, text)
        text = IPV4.sub(self.address_match, text)
        text = DNS_CONTEXT.sub(lambda m: m["label"] + self.host(m["value"].strip("\"'")), text)
        text = DNS_NAME.sub(self.dns_match, text)
        return text if len(text) <= limit else text[:limit - 1] + "…"


def prepare_evidence(evidence: list[Evidence]) -> list[dict]:
    """Prioritize matches within the budget, then preserve export order."""
    prioritized = sorted(enumerate(evidence), key=lambda pair: pair[1].match_reason is None)
    selected = [item for _, item in sorted(prioritized[:MAX_EVIDENCE])]
    redactor = Redactor(selected)
    records = []
    for index, item in enumerate(selected, start=1):
        event = item.event
        host = redactor.clean_label(event.hostname)
        service = redactor.clean_label(event.service)
        if service:
            service = (
                redactor.host(service) if event.source_type == SourceType.DOCKER
                else redactor.redact(service, MAX_LABEL_CHARS)
            )
        records.append({
            "id": index,
            "source_type": event.source_type,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "hostname": redactor.host(host) if host else None,
            "service": service,
            "severity": event.severity,
            "event_id": event.event_id,
            "match_reason": item.match_reason,
            "message": redactor.redact(event.message, MAX_MESSAGE_CHARS),
        })
    return records
