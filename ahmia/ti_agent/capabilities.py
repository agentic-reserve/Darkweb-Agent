"""Capability registry (DT–LM): metadata for orchestration; live data requires lawful provider hooks."""
from __future__ import annotations

from typing import Any, TypedDict


class CapabilityInfo(TypedDict):
    code: str
    name: str
    description: str


CAPABILITIES: dict[str, CapabilityInfo] = {
    "DT": {
        "code": "DT",
        "name": "Darkweb Tracker",
        "description": (
            "Structured analysis for deep/dark web–style indicators you paste; "
            "broad multi-indicator search requires integrating licensed intelligence feeds."
        ),
    },
    "TT": {
        "code": "TT",
        "name": "Telegram Tracker",
        "description": (
            "Defensive framing for Telegram-related context you supply; "
            "channel/user/message search requires Telegram API access and lawful scope."
        ),
    },
    "CL": {
        "code": "CL",
        "name": "Credential Lookout",
        "description": (
            "Triage pasted credential-related artifacts (redacted); "
            "breach corpus search requires a lawful breach-intelligence provider."
        ),
    },
    "CDS": {
        "code": "CDS",
        "name": "Compromised Data Set",
        "description": (
            "Analysis of stealer/infected-device–style indicators you provide; "
            "dataset search requires vetted malware-intel integrations."
        ),
    },
    "CB": {
        "code": "CB",
        "name": "Combo Binder",
        "description": (
            "ID/password combo format triage on analyst-supplied samples; "
            "large-scale combo search requires dedicated breach data under contract."
        ),
    },
    "UB": {
        "code": "UB",
        "name": "ULP Binder",
        "description": (
            "URL–login–password format triage on authorized samples; "
            "bulk ULP search requires lawful data sources."
        ),
    },
    "RM": {
        "code": "RM",
        "name": "Ransomware Monitoring",
        "description": (
            "Summarize ransomware incident notes you paste; "
            "continuous group monitoring requires incident feeds and compliance review."
        ),
    },
    "GM": {
        "code": "GM",
        "name": "Government Monitoring",
        "description": (
            "Defensive sector context for government-themed threats from your notes; "
            "operational monitoring requires approved intelligence programs."
        ),
    },
    "LM": {
        "code": "LM",
        "name": "Leaked Monitoring",
        "description": (
            "Enterprise leak/monitoring framing from authorized material; "
            "automated enterprise leak surveillance requires enterprise TI platforms."
        ),
    },
}

VALID_CODES = frozenset(CAPABILITIES.keys())


def capability_dict_list() -> list[dict[str, Any]]:
    return [dict(v) for v in CAPABILITIES.values()]
