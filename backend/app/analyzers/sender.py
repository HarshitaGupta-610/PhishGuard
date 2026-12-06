"""Sender identity analysis (display name vs address, reply-to/return-path mismatch, free-mail abuse)."""
from __future__ import annotations

import re

from .domain import BRANDS, FREEMAIL, analyze_host, registered_domain


def analyze_sender_identity(parsed: dict) -> dict:
    frm = parsed["from"]
    findings: list[dict] = []
    name = frm["name"].lower()
    dom = registered_domain(frm["domain"]) if frm["domain"] else ""

    def add(code, desc, pts, sev):
        findings.append({"code": code, "description": desc, "points": pts, "severity": sev})

    if not frm["address"]:
        add("no_sender", "Message has no parseable From address", 10, "medium")

    legit_all = {d for ds in BRANDS.values() for d in ds}
    for brand, domains in BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", name) and dom and dom not in domains and dom not in legit_all:
            add("display_name_brand_mismatch",
                f"Display name claims '{brand}' but the address is @{frm['domain']}", 28, "high")
            break
    m = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", frm["name"])
    if m and m.group(0).lower() != frm["address"]:
        add("display_name_spoof", f"Display name contains a different email address ({m.group(0)})", 25, "high")
    if dom in FREEMAIL and re.search(r"\b(support|security|billing|admin|service|helpdesk|payroll|hr|ceo|accounts?)\b", name):
        add("freemail_authority", f"Role/authority name '{frm['name']}' sent from free-mail provider {dom}", 14, "medium")

    rt = parsed.get("reply_to")
    if rt and rt["domain"] and dom and registered_domain(rt["domain"]) != dom:
        add("reply_to_mismatch", f"Reply-To domain ({rt['domain']}) differs from From domain ({frm['domain']})", 18, "high")
    rp = parsed.get("return_path")
    if rp and rp["domain"] and dom and registered_domain(rp["domain"]) != dom:
        add("return_path_mismatch", f"Return-Path domain ({rp['domain']}) differs from From domain", 8, "low")

    dom_analysis = analyze_host(frm["domain"]) if frm["domain"] else None
    return {"address": frm["address"], "display_name": frm["name"], "domain": frm["domain"],
            "findings": findings, "domain_analysis": dom_analysis}
