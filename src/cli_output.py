"""Render untrusted log and report text for a terminal."""

import unicodedata

MAX_MESSAGE_CHARS = 4_000
MAX_METADATA_CHARS = 256


def preview(value: str, limit: int) -> str:
    if len(value) > limit:
        return value[:limit - 1] + "…"
    return value


def terminal_text(value: str) -> str:
    return "".join(
        ascii(character)[1:-1]
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else character
        for character in value
    )


def print_report(report: dict) -> None:
    print(f"Severity {terminal_text(report['severity'])}")
    print(terminal_text(report["summary"]))
    if report["likely_causes"]:
        print("\nLikely causes")
        for cause in report["likely_causes"]:
            ids = ", ".join(str(ref) for ref in cause["evidence_ids"])
            print(f"- {terminal_text(cause['description'])} (evidence {ids})")
    if report["uncertainties"]:
        print("\nUncertainties")
        for item in report["uncertainties"]:
            print(f"- {terminal_text(item)}")
    print("\nRecommended checks")
    for item in report["recommendations"]:
        print(f"- {terminal_text(item)}")
