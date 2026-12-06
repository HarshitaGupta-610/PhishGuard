"""Email parsing. Pure parsing only: nothing is rendered, opened, fetched or executed."""
from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

DANGEROUS_EXT = {
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "ps1", "msi", "jar",
    "hta", "lnk", "iso", "img", "dll", "reg", "docm", "xlsm", "pptm", "html", "htm", "svg", "one",
}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab"}


class _HTMLExtractor(HTMLParser):
    """Collects visible text, anchors, forms and tracking pixels from HTML (no rendering)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.anchors: list[dict] = []
        self.forms: list[dict] = []
        self.pixels = 0
        self._a: dict | None = None
        self._skip = 0
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self._a = {"href": a["href"].strip(), "text": ""}
        elif tag == "form":
            self._form = {"action": (a.get("action") or "").strip(), "has_password": False}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None and (a.get("type") or "").lower() == "password":
            self._form["has_password"] = True
        elif tag == "img":
            w, h = (a.get("width") or "").strip(), (a.get("height") or "").strip()
            if w in ("0", "1") and h in ("0", "1"):
                self.pixels += 1
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._a is not None:
            self._a["text"] = " ".join(self._a["text"].split())
            self.anchors.append(self._a)
            self._a = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._a is not None:
            self._a["text"] += data


def html_to_text(html: str) -> tuple[str, dict]:
    p = _HTMLExtractor()
    try:
        p.feed(html)
    except Exception:  # malformed HTML must never crash the pipeline
        pass
    text = re.sub(r"\n\s*\n+", "\n\n", "".join(p.text))
    return text.strip(), {"anchors": p.anchors, "forms": p.forms, "tracking_pixels": p.pixels}


def _addr(value: str | None) -> dict:
    name, addr = parseaddr(value or "")
    addr = addr.strip().lower()
    return {"raw": value or "", "name": name.strip(), "address": addr,
            "domain": addr.rsplit("@", 1)[1] if "@" in addr else ""}


def parse_raw_email(raw: bytes | str) -> dict:
    """Parse a raw RFC-822 message (or a bare pasted body) into a plain dict."""
    data = raw.encode("utf-8", "replace") if isinstance(raw, str) else raw
    msg = BytesParser(policy=policy.default).parsebytes(data)

    headers = [(k, str(v)) for k, v in msg.items()]
    names = {k.lower() for k, _ in headers}
    headers_available = bool(names & {"from", "received", "subject", "return-path", "authentication-results"})

    def h(name: str) -> str:
        v = msg.get(name)
        return str(v) if v is not None else ""

    body_text, body_html, atts = "", "", []
    html_meta = {"anchors": [], "forms": [], "tracking_pixels": 0}
    if headers_available:
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            fname = part.get_filename()
            disp = (part.get_content_disposition() or "").lower()
            if fname or disp == "attachment":
                payload = part.get_payload(decode=True) or b""
                ext = (fname or "").rsplit(".", 1)[-1].lower() if fname and "." in fname else ""
                atts.append({"filename": fname or "(unnamed)", "content_type": ctype, "size": len(payload),
                             "sha256": hashlib.sha256(payload).hexdigest(), "extension": ext})
                continue
            try:
                content = part.get_content()
            except Exception:
                content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            if ctype == "text/plain" and not body_text:
                body_text = str(content)
            elif ctype == "text/html" and not body_html:
                body_html = str(content)
        if body_html:
            html_text, html_meta = html_to_text(body_html)
            if not body_text:
                body_text = html_text
    else:  # no headers: treat everything as body text
        body_text = data.decode("utf-8", "replace")
        if re.search(r"<(html|a\s|body|div|p)[\s>]", body_text, re.I):
            body_html = body_text
            body_text, html_meta = html_to_text(body_html)

    received = [v for k, v in headers if k.lower() == "received"]
    return {
        "headers_available": headers_available,
        "headers": headers,
        "subject": h("subject").strip(),
        "from": _addr(h("from")),
        "reply_to": _addr(h("reply-to")) if h("reply-to") else None,
        "return_path": _addr(h("return-path")) if h("return-path") else None,
        "to": [a for _, a in getaddresses([h("to")]) if a],
        "date": h("date"),
        "message_id": h("message-id"),
        "received_chain": received,
        "x_mailer": h("x-mailer"),
        "body_text": body_text.strip(),
        "body_html_present": bool(body_html),
        "html": html_meta,
        "attachments": atts,
        "size_bytes": len(data),
    }
