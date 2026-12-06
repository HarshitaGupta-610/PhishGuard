"""Evidence record shared by tools, reasoning and reports."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Evidence:
    id: str                      # stable key, used to de-duplicate
    tool: str                    # tool that produced it
    category: str                # content | sender | domain | url | authentication | attachment | intel | inference | positive
    title: str
    detail: str
    severity: str                # info | low | medium | high | critical
    points: float                # signed contribution to rule score (negative = reassuring)
    kind: str = "rule"           # rule | inference | positive | intel | info
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.points = round(float(self.points), 1)

    def to_dict(self) -> dict:
        return asdict(self)
