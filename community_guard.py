"""Conservative, testable community moderation decisions."""
from dataclasses import dataclass
import json
import re

@dataclass(frozen=True)
class Decision:
    action: str
    reason: str

WEAK = re.compile(r"pua|pup|potentially unwanted|adlibrary|riskware|testkey|debugkey|generic|heuristic|suspicious", re.I)
_ARCHIVE_SIG = re.compile(r"^Archive \[[^\]]+\]\s*->\s*(?:MalwareBazaar|ClamAV):\s*", re.I)


def evidence(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    return [str(v) for v in value[:30] if isinstance(v, str)] if isinstance(value, list) else []


def decide(verdict, findings=None):
    if verdict == "Clean":
        return Decision("allow", "no_known_threats")
    if verdict in ("Suspicious", "Unverified", None, ""):
        return Decision("warn", "review_required")
    if verdict != "Malicious":
        return Decision("warn", "unknown_verdict")
    entries = evidence(findings)
    if any(
        (x.startswith(("MalwareBazaar:", "ClamAV:")) or _ARCHIVE_SIG.match(x))
        and not WEAK.search(x)
        for x in entries
    ):
        return Decision("remove", "signature_detection")
    vendors = set()
    for x in entries:
        m = re.match(r"^([a-zA-Z0-9._-]{2,50}):\s*(.+)$", x)
        if m and not WEAK.search(x) and m.group(1).lower() not in ("yara", "archive"):
            vendors.add(m.group(1).lower())
    if len(vendors) >= 3:
        return Decision("remove", "independent_vendor_consensus")
    return Decision("warn", "insufficient_evidence")
