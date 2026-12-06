"""Shared types + DB cache for threat-intel providers. Results are real provider responses or an
explicit 'unavailable'/'error' status. We never invent a finding."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from ..config import get_settings
from ..database import SessionLocal
from ..models import IntelCache

# status values: ok | not_found | unavailable | rate_limited | error
@dataclass
class IntelResult:
    provider: str
    indicator: str
    kind: str                     # url | domain
    status: str
    detail: str = ""
    malicious: bool | None = None  # None = no verdict available
    suspicious: bool | None = None
    data: dict[str, Any] = field(default_factory=dict)
    cached: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def unavailable(provider: str, indicator: str, kind: str, why: str) -> IntelResult:
    return IntelResult(provider, indicator, kind, "unavailable", why)


def cache_get(provider: str, indicator: str) -> IntelResult | None:
    ttl = timedelta(hours=get_settings().intel_cache_hours)
    with SessionLocal() as db:
        row = db.execute(select(IntelCache).where(IntelCache.provider == provider, IntelCache.indicator == indicator)).scalar_one_or_none()
        if row and datetime.now(timezone.utc) - row.fetched_at.replace(tzinfo=row.fetched_at.tzinfo or timezone.utc) < ttl:
            r = IntelResult(**row.result)
            r.cached = True
            return r
    return None


def cache_put(res: IntelResult) -> None:
    if res.status not in ("ok", "not_found"):   # only cache real answers
        return
    with SessionLocal() as db:
        row = db.execute(select(IntelCache).where(IntelCache.provider == res.provider, IntelCache.indicator == res.indicator)).scalar_one_or_none()
        payload = res.to_dict()
        if row:
            row.result, row.fetched_at = payload, datetime.now(timezone.utc)
        else:
            db.add(IntelCache(provider=res.provider, kind=res.kind, indicator=res.indicator, result=payload))
        db.commit()
