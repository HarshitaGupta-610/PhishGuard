"""URLhaus (abuse.ch) lookups. The API needs a free Auth-Key (URLHAUS_API_KEY)."""
from __future__ import annotations

import httpx

from ..config import get_settings
from .base import IntelResult, cache_get, cache_put, unavailable

BASE = "https://urlhaus-api.abuse.ch/v1"
PROVIDER = "urlhaus"


def configured() -> bool:
    return bool(get_settings().urlhaus_api_key)


def lookup(indicator: str, kind: str, *, transport: httpx.BaseTransport | None = None) -> IntelResult:
    s = get_settings()
    if not s.urlhaus_api_key:
        return unavailable(PROVIDER, indicator, kind, "URLHAUS_API_KEY is not configured")
    if (c := cache_get(PROVIDER, indicator)):
        return c
    endpoint, field = ("/url/", "url") if kind == "url" else ("/host/", "host")
    try:
        with httpx.Client(timeout=s.http_timeout, transport=transport) as cli:
            r = cli.post(BASE + endpoint, data={field: indicator}, headers={"Auth-Key": s.urlhaus_api_key})
    except httpx.HTTPError as e:
        return IntelResult(PROVIDER, indicator, kind, "error", f"Network error: {type(e).__name__}")
    if r.status_code in (401, 403):
        return IntelResult(PROVIDER, indicator, kind, "error", "URLhaus rejected the Auth-Key")
    if r.status_code != 200:
        return IntelResult(PROVIDER, indicator, kind, "error", f"HTTP {r.status_code}")
    try:
        j = r.json()
    except ValueError:
        return IntelResult(PROVIDER, indicator, kind, "error", "Unexpected URLhaus response format")
    qs = j.get("query_status")
    if qs in ("no_results", "invalid_url", "invalid_host"):
        res = IntelResult(PROVIDER, indicator, kind, "not_found", "Not listed in URLhaus")
    elif qs == "ok":
        if kind == "url":
            online = j.get("url_status")
            data = {"url_status": online, "threat": j.get("threat"), "tags": j.get("tags"), "date_added": j.get("date_added"),
                    "blacklists": j.get("blacklists"), "reference": j.get("urlhaus_reference")}
            res = IntelResult(PROVIDER, indicator, kind, "ok", f"Listed in URLhaus: {j.get('threat') or 'malware distribution'} ({online})",
                              malicious=True, data=data)
        else:
            n = int(j.get("url_count") or 0)
            res = IntelResult(PROVIDER, indicator, kind, "ok", f"Host has {n} URLhaus-listed URL(s)", malicious=n > 0,
                              data={"url_count": n, "blacklists": j.get("blacklists"), "reference": j.get("urlhaus_reference")})
    else:
        return IntelResult(PROVIDER, indicator, kind, "error", f"Unexpected status: {qs}")
    cache_put(res)
    return res
