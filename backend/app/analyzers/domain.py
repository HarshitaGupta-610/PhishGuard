"""URL / domain analysis: structure, lookalike (typosquat/homoglyph/combosquat) detection.

Everything here is offline and deterministic. Domain age / WHOIS is NOT checked
(reported as not checked); VirusTotal's domain record is used for age if a key is configured.
"""
from __future__ import annotations

import math
import re
from urllib.parse import urlparse

# Brand -> legitimate registered domains. Extend freely.
BRANDS: dict[str, list[str]] = {
    "paypal": ["paypal.com", "paypal.me"], "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "office365.com"],
    "google": ["google.com", "gmail.com", "googlemail.com"], "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"], "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"], "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"], "dhl": ["dhl.com", "dhl.de"], "fedex": ["fedex.com"], "ups": ["ups.com"],
    "chase": ["chase.com"], "bankofamerica": ["bankofamerica.com"], "wellsfargo": ["wellsfargo.com"],
    "hdfcbank": ["hdfcbank.com"], "icicibank": ["icicibank.com"], "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "paytm": ["paytm.com"], "irctc": ["irctc.co.in"], "incometax": ["incometax.gov.in"],
    "dropbox": ["dropbox.com"], "docusign": ["docusign.com", "docusign.net"], "adobe": ["adobe.com"],
    "github": ["github.com"], "zoom": ["zoom.us"], "whatsapp": ["whatsapp.com"], "coinbase": ["coinbase.com"],
    "binance": ["binance.com"], "steam": ["steampowered.com", "steamcommunity.com"], "spotify": ["spotify.com"],
}
FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me", "protonmail.com",
            "icloud.com", "mail.com", "gmx.com", "yandex.com", "rediffmail.com", "live.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "s.id"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "support", "loan", "rest",
              "icu", "buzz", "cyou", "cfd", "sbs", "monster", "live", "fit", "men", "country", "stream", "download"}
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.in", "org.in", "gov.in", "ac.in", "net.in",
                "com.br", "co.jp", "co.nz", "com.sg", "co.za", "com.mx", "com.cn", "com.tr", "com.pk", "co.id"}
BAIT_WORDS = ("login", "signin", "secure", "verify", "account", "update", "confirm", "support", "billing", "wallet", "auth", "recover")
HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a", "!": "i", "|": "l",
              "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g"}
_IP = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    if _IP.match(host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def damerau_levenshtein(a: str, b: str) -> int:
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def _decode_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except Exception:
        return host


def _skeleton(label: str) -> str:
    s = "".join(HOMOGLYPHS.get(c, c) for c in label.lower())
    return s.replace("rn", "m").replace("vv", "w")


def detect_lookalike(host: str) -> dict:
    """Return the strongest brand-impersonation signal for a host, or {}."""
    reg = registered_domain(host)
    legit = {d for ds in BRANDS.values() for d in ds}
    if reg in legit or any(host == d or host.endswith("." + d) for d in legit):
        return {}
    label = reg.split(".")[0]
    decoded = _decode_idna(host)
    best: dict = {}

    def consider(kind, brand, score, why):
        nonlocal best
        if score > best.get("score", 0):
            best = {"kind": kind, "brand": brand, "score": round(score, 2), "explanation": why,
                    "legit_domain": BRANDS[brand][0]}

    for brand, domains in BRANDS.items():
        # brand used as a subdomain of an unrelated registered domain: paypal.com.evil.xyz
        sub = host[: -len(reg)].strip(".") if host.endswith(reg) else ""
        if sub and any(re.search(rf"(^|[.\-]){re.escape(d.split('.')[0])}([.\-]|$)", sub) for d in domains[:1]):
            consider("brand_in_subdomain", brand, 0.9, f"'{brand}' appears in the subdomain of unrelated domain {reg}")
        sk = _skeleton(label)
        if label != brand and sk == brand:
            consider("homoglyph", brand, 0.97, f"'{label}' is a character-substitution lookalike of '{brand}'")
        if len(brand) >= 4:
            dist = damerau_levenshtein(label, brand)
            if 0 < dist <= (1 if len(brand) <= 6 else 2) and abs(len(label) - len(brand)) <= 2:
                consider("typosquat", brand, 0.95 - 0.1 * (dist - 1), f"'{label}' is {dist} edit(s) from '{brand}'")
            if brand in label and label != brand:
                consider("combosquat", brand, 0.85, f"'{label}' embeds the brand name '{brand}' in an unrelated domain")
            elif brand in _skeleton(label) and label != brand:
                consider("combosquat", brand, 0.88, f"'{label}' embeds a character-substituted '{brand}' in an unrelated domain")
        if decoded != host and _skeleton(decoded.split(".")[-2] if "." in decoded else decoded) == brand:
            consider("idn_homograph", brand, 0.98, "internationalised domain visually imitates the brand")
    return best


def analyze_host(host: str, *, url: str | None = None) -> dict:
    """Structural and lookalike analysis of a hostname (and optionally the full URL)."""
    host = host.lower().strip(".")
    reg = registered_domain(host)
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    flags: list[dict] = []

    def flag(code, desc, pts, sev="medium"):
        flags.append({"code": code, "description": desc, "points": pts, "severity": sev})

    is_ip = bool(_IP.match(host))
    if is_ip:
        flag("ip_host", "URL uses a raw IP address instead of a domain name", 18, "high")
    if host in SHORTENERS or reg in SHORTENERS:
        flag("url_shortener", f"{reg} is a URL shortener that hides the real destination", 10)
    if tld in RISKY_TLDS:
        flag("risky_tld", f".{tld} is frequently abused for throw-away phishing domains", 8, "low")
    if "xn--" in host:
        flag("punycode", f"Punycode/IDN domain (decodes to '{_decode_idna(host)}')", 15, "high")
    sub_depth = max(0, len(host.split(".")) - len(reg.split(".")))
    if sub_depth >= 3:
        flag("deep_subdomain", f"{sub_depth} subdomain levels, used to bury the real domain", 8, "low")
    label = reg.split(".")[0]
    if label.count("-") >= 2:
        flag("many_hyphens", "Domain name contains several hyphens", 6, "low")
    if sum(c.isdigit() for c in label) >= 4:
        flag("digits", "Domain name contains many digits", 5, "low")
    bare = label.replace("-", "")
    digits = sum(c.isdigit() for c in bare)
    if len(bare) >= 8 and (re.search(r"[bcdfghjklmnpqrstvwxz]{5,}", bare) or (digits >= 3 and len(bare) - digits >= 3)):
        flag("high_entropy", "Domain label looks randomly generated", 8, "low")
    if any(w in host for w in BAIT_WORDS) and reg not in {d for ds in BRANDS.values() for d in ds}:
        flag("bait_keywords", "Host contains credential-bait keywords (login/verify/secure...)", 6, "low")

    look = detect_lookalike(host) if not is_ip else {}
    if look:
        flag(f"lookalike_{look['kind']}", f"Possible impersonation of {look['brand']}: {look['explanation']}",
             int(35 * look["score"]), "critical" if look["score"] >= 0.9 else "high")

    url_info = {}
    if url:
        p = urlparse(url)
        url_info = {"scheme": p.scheme, "path": p.path, "query": bool(p.query), "port": p.port}
        if p.scheme == "http":
            flag("no_tls", "Link is plain HTTP (no encryption)", 5, "low")
        if "@" in (p.netloc or ""):
            flag("userinfo_in_url", "URL contains '@' credentials trick to disguise the host", 20, "high")
        if p.port and p.port not in (80, 443):
            flag("odd_port", f"Non-standard port {p.port}", 6, "low")
        if len(url) > 200:
            flag("long_url", "Very long URL", 4, "low")
        if re.search(r"\.(exe|scr|msi|zip|js|hta|apk)(\?|$)", p.path, re.I):
            flag("executable_download", "Link points directly to an executable/archive download", 20, "high")

    return {
        "host": host, "registered_domain": reg, "tld": tld, "is_ip": is_ip, "subdomain_depth": sub_depth,
        "lookalike": look, "flags": flags, "url": url_info,
        "heuristic_score": min(100, sum(f["points"] for f in flags)),
        "domain_age": {"checked": False, "note": "WHOIS/domain age is not queried offline"},
    }


# ---------------------------------------------------------------- URL extraction
_URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'`\]\)]+)""")
_BARE_DOMAIN = re.compile(r"(?i)^(?:https?://)?([a-z0-9.\-]+\.[a-z]{2,})(?:[/:?#].*)?$")


def normalize_url(u: str) -> str | None:
    u = u.strip().rstrip(".,;:!?'\"")
    if u.lower().startswith("www."):
        u = "http://" + u
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    return u


def extract_urls_from(text: str, anchors: list[dict], forms: list[dict]) -> list[dict]:
    """Return unique URLs with provenance and display-text mismatch flags. Never fetches anything."""
    seen: dict[str, dict] = {}

    def add(url, source, display=None):
        n = normalize_url(url)
        if not n:
            return
        entry = seen.setdefault(n, {"url": n, "host": urlparse(n).hostname.lower(), "sources": [], "display_texts": [], "mismatch": False})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if display:
            entry["display_texts"].append(display)
            m = _BARE_DOMAIN.match(display.strip())
            if m and registered_domain(m.group(1).lower()) != registered_domain(entry["host"]):
                entry["mismatch"] = True
                entry["mismatch_detail"] = f"Link text shows '{m.group(1).lower()}' but goes to '{entry['host']}'"

    for a in anchors:
        add(a["href"], "html_anchor", a.get("text"))
    for f in forms:
        if f.get("action"):
            add(f["action"], "form_action")
    for m in _URL_RE.finditer(text or ""):
        add(m.group(1), "body_text")
    return list(seen.values())
