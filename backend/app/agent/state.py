"""Investigation state: everything the agent knows, has done and is still missing."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..reasoning.evidence import Evidence

DEFAULT_PREFS = {
    "use_external_intel": True,      # allow VirusTotal / URLhaus lookups
    "share_with_gemini": True,       # send a redacted evidence summary (no body text) to Gemini if a key is set
    "max_url_lookups": 6,            # reputation lookups per investigation (VT free tier is 4/min)
    "threshold_phishing": 70,
    "threshold_suspicious": 40,
}


@dataclass
class ToolResult:
    status: str                      # completed | unavailable | failed | skipped
    summary: str
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class InvestigationState:
    investigation_id: str
    raw: bytes
    prefs: dict = field(default_factory=lambda: dict(DEFAULT_PREFS))
    parsed: dict | None = None
    content: dict | None = None
    urls: list[dict] = field(default_factory=list)
    hosts: dict[str, dict] = field(default_factory=dict)         # host -> analyze_host result (+role)
    url_intel: dict[str, list[dict]] = field(default_factory=dict)
    domain_intel: dict[str, list[dict]] = field(default_factory=dict)
    auth: dict | None = None
    sender: dict | None = None
    attachments: list[dict] = field(default_factory=list)
    attachment_findings: list[dict] = field(default_factory=list)
    evidence: dict[str, Evidence] = field(default_factory=dict)
    inferences: list[dict] = field(default_factory=list)
    fuzzy: dict | None = None
    risk: dict | None = None
    missing: list[str] = field(default_factory=list)
    gemini_notes: list[str] = field(default_factory=list)
    done: set[str] = field(default_factory=set)                 # "tool:arg" keys already executed

    def add_evidence(self, ev: Evidence) -> None:
        self.evidence.setdefault(ev.id, ev)

    def remove_evidence(self, kind: str) -> None:
        for k in [k for k, e in self.evidence.items() if e.kind == kind]:
            del self.evidence[k]
