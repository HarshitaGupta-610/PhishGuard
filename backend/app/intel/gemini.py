"""Gemini API client: used ONLY for (a) optional planning suggestions restricted to a tool whitelist and
(b) natural-language explanation of evidence the system already collected. It never produces verdicts or
threat intelligence; failures degrade gracefully to deterministic templates."""
from __future__ import annotations

import json
import re

import httpx

from ..config import get_settings

BASE = "https://generativelanguage.googleapis.com/v1beta"


def configured() -> bool:
    return bool(get_settings().gemini_api_key)


def generate(prompt: str, *, json_mode: bool = False, transport: httpx.BaseTransport | None = None) -> tuple[str | None, str]:
    """Returns (text, status). status: ok | unavailable | error"""
    s = get_settings()
    if not s.gemini_api_key:
        return None, "unavailable"
    body = {"contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900,
                                 **({"responseMimeType": "application/json"} if json_mode else {})}}
    try:
        with httpx.Client(timeout=max(s.http_timeout, 20), transport=transport) as cli:
            r = cli.post(f"{BASE}/models/{s.gemini_model}:generateContent", json=body, headers={"x-goog-api-key": s.gemini_api_key})
        if r.status_code != 200:
            return None, "error"
        parts = r.json()["candidates"][0]["content"]["parts"]
        return "".join(p.get("text", "") for p in parts).strip(), "ok"
    except (httpx.HTTPError, KeyError, IndexError, ValueError):
        return None, "error"


def suggest_extra_tools(summary: dict, allowed: list[str]) -> tuple[list[str], str, str]:
    """Ask Gemini which extra whitelisted tools to run. Returns (tools, rationale, status)."""
    prompt = (
        "You assist an automated phishing investigation. Given the evidence summary (JSON) choose which additional "
        f"tools, ONLY from this list {allowed}, would reduce uncertainty. Reply as JSON "
        '{"tools": [..], "rationale": "one sentence"}. Choose [] if nothing is needed.\n\n' + json.dumps(summary)[:6000])
    text, status = generate(prompt, json_mode=True)
    if status != "ok" or not text:
        return [], "", status
    try:
        j = json.loads(re.sub(r"^```(?:json)?|```$", "", text.strip()))
        tools = [t for t in j.get("tools", []) if t in allowed]
        return tools, str(j.get("rationale", ""))[:300], "ok"
    except (ValueError, AttributeError):
        return [], "", "error"


def explain(summary: dict) -> tuple[str | None, str]:
    prompt = (
        "You are a security analyst writing for a non-expert. Using ONLY the findings in the JSON below, explain in 4-6 "
        "sentences why the email received this verdict. Do not add facts, do not invent threat intelligence, and say "
        "so if intelligence sources were unavailable. No markdown.\n\n" + json.dumps(summary)[:8000])
    return generate(prompt)


def ping() -> tuple[bool, str]:
    s = get_settings()
    if not s.gemini_api_key:
        return False, "GEMINI_API_KEY is not configured"
    try:
        r = httpx.get(f"{BASE}/models", params={"pageSize": 1}, headers={"x-goog-api-key": s.gemini_api_key}, timeout=s.http_timeout)
        return (r.status_code == 200, "Connected" if r.status_code == 200 else f"HTTP {r.status_code}")
    except httpx.HTTPError as e:
        return False, f"Network error: {type(e).__name__}"
