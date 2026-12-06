"""VirusTotal v3 lookups (read-only; we do NOT submit URLs for scanning, so nothing is fetched on our behalf)."""
from __future__ import annotations

import base64

import httpx

from ..config import get_settings
from .base import IntelResult, cache_get, cache_put, unavailable

BASE = "https://www.virustotal.com/api/v3"
PROVIDER = "virustotal"


def configured() -> bool:
    return bool(get_settings().virustotal_api_key)


def _stats_result(indicator, kind, attrs) -> IntelResult:
    stats = attrs.get("last_analysis_stats", {}) or {}
    mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    data = {"stats": stats, "reputation": attrs.get("reputation"), "categories": attrs.get("categories"),
            "last_analysis_date": attrs.get("last_analysis_date"), "creation_date": attrs.get("creation_date"),
            "total_engines": sum(stats.values()) if stats else 0}
    detail = f"{mal} malicious / {sus} suspicious of {data['total_engines']} engines"
    return IntelResult(PROVIDER, indicator, kind, "ok", detail, malicious=mal >= 2 or (mal >= 1 and sus >= 1),
                       suspicious=mal == 1 or sus >= 2, data=data)


def lookup(indicator: str, kind: str, *, transport: httpx.BaseTransport | None = None) -> IntelResult:
    s = get_settings()
    if not s.virustotal_api_key:
        return unavailable(PROVIDER, indicator, kind, "VIRUSTOTAL_API_KEY is not configured")
    if (c := cache_get(PROVIDER, indicator)):
        return c
    path = f"/urls/{base64.urlsafe_b64encode(indicator.encode()).decode().rstrip('=')}" if kind == "url" else f"/domains/{indicator}"
    try:
        with httpx.Client(timeout=s.http_timeout, transport=transport) as cli:
            r = cli.get(BASE + path, headers={"x-apikey": s.virustotal_api_key})
    except httpx.HTTPError as e:
        return IntelResult(PROVIDER, indicator, kind, "error", f"Network error: {type(e).__name__}")
    if r.status_code == 404:
        res = IntelResult(PROVIDER, indicator, kind, "not_found", "Not previously analysed by VirusTotal (not submitted by PhishGuard)")
    elif r.status_code == 429:
        return IntelResult(PROVIDER, indicator, kind, "rate_limited", "VirusTotal rate limit reached")
    elif r.status_code in (401, 403):
        return IntelResult(PROVIDER, indicator, kind, "error", "VirusTotal rejected the API key")
    elif r.status_code != 200:
        return IntelResult(PROVIDER, indicator, kind, "error", f"HTTP {r.status_code}")
    else:
        try:
            res = _stats_result(indicator, kind, r.json()["data"]["attributes"])
        except (KeyError, ValueError):
            return IntelResult(PROVIDER, indicator, kind, "error", "Unexpected VirusTotal response format")
    cache_put(res)
    return res
