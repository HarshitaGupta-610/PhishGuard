"""SPF / DKIM / DMARC inspection from headers already present in the message.

We read what the *receiving* server recorded (Authentication-Results, Received-SPF, DKIM-Signature).
We do not perform live DNS lookups, so absent headers are reported as "not available", never guessed.
"""
from __future__ import annotations

import re

from .domain import registered_domain

_RES = re.compile(r"\b(spf|dkim|dmarc|arc)=(pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass)", re.I)


def inspect_authentication(parsed: dict) -> dict:
    if not parsed["headers_available"]:
        return {"available": False, "reason": "No email headers were provided (body only)."}
    hdrs = parsed["headers"]
    ar = [v for k, v in hdrs if k.lower() == "authentication-results"]
    out: dict = {"available": False, "spf": None, "dkim": None, "dmarc": None, "dmarc_policy": None,
                 "dkim_domains": [], "alignment": {}, "findings": []}

    for line in ar:
        for mech, res in _RES.findall(line):
            mech, res = mech.lower(), res.lower()
            if mech in ("spf", "dkim", "dmarc") and out[mech] is None:  # first (closest to receiver) wins
                out[mech] = res
        m = re.search(r"dmarc=\w+[^;]*?\bp=(\w+)", line, re.I)
        if m and not out["dmarc_policy"]:
            out["dmarc_policy"] = m.group(1).lower()

    spf_hdr = next((v for k, v in hdrs if k.lower() == "received-spf"), "")
    if out["spf"] is None and spf_hdr:
        m = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)", spf_hdr, re.I)
        if m:
            out["spf"] = m.group(1).lower()

    sigs = [v for k, v in hdrs if k.lower() == "dkim-signature"]
    for s in sigs:
        d = re.search(r"\bd=([^;\s]+)", s)
        if d:
            out["dkim_domains"].append(d.group(1).lower())
    out["dkim_signature_present"] = bool(sigs)
    out["available"] = any(out[k] for k in ("spf", "dkim", "dmarc")) or bool(sigs)
    if not out["available"]:
        out["reason"] = "Headers present but no Authentication-Results / Received-SPF / DKIM-Signature found."
        return out

    from_dom = registered_domain(parsed["from"]["domain"]) if parsed["from"]["domain"] else ""
    rp = parsed.get("return_path")
    if from_dom and rp and rp["domain"]:
        out["alignment"]["return_path_aligned"] = registered_domain(rp["domain"]) == from_dom
    if from_dom and out["dkim_domains"]:
        out["alignment"]["dkim_aligned"] = any(registered_domain(d) == from_dom for d in out["dkim_domains"])
    rt = parsed.get("reply_to")
    if from_dom and rt and rt["domain"]:
        out["alignment"]["reply_to_aligned"] = registered_domain(rt["domain"]) == from_dom

    bad = {"fail", "softfail", "permerror"}
    for mech in ("spf", "dkim", "dmarc"):
        v = out[mech]
        if v in bad:
            out["findings"].append({"mechanism": mech, "result": v, "good": False})
        elif v == "pass":
            out["findings"].append({"mechanism": mech, "result": v, "good": True})
    out["all_pass"] = all(out[m] == "pass" for m in ("spf", "dkim", "dmarc") if out[m] is not None) and any(out[m] for m in ("spf", "dkim", "dmarc"))
    out["any_fail"] = any(out[m] in bad for m in ("spf", "dkim", "dmarc"))
    return out
