from app.analyzers import auth, domain, email_parser, sender
from tests.conftest import sample


def test_parse_headers_html_and_attachment():
    p = email_parser.parse_raw_email(sample("01_paypal"))
    assert p["headers_available"] and p["from"]["domain"] == "paypa1-secure-verify.top"
    assert p["reply_to"]["domain"] == "paypa1-help.xyz"
    assert any(f["has_password"] for f in p["html"]["forms"]) and p["html"]["tracking_pixels"] == 1
    a = email_parser.parse_raw_email(sample("03_dhl"))["attachments"]
    assert a[0]["filename"] == "invoice_4421.pdf.exe" and len(a[0]["sha256"]) == 64 and a[0]["extension"] == "exe"


def test_body_only_paste_has_no_headers():
    p = email_parser.parse_raw_email("Dear customer, click http://evil.example/x now")
    assert not p["headers_available"] and "click" in p["body_text"]


def test_malformed_input_does_not_crash():
    assert email_parser.parse_raw_email(b"\xff\xfe\x00garbage <<<>>>")["size_bytes"] > 0


def test_lookalike_detection():
    for host, kind in [("paypa1.com", "homoglyph"), ("paypal.com.secure-login.xyz", "brand_in_subdomain"), ("micros0ft-support.top", "combosquat")]:
        assert domain.detect_lookalike(host).get("kind") == kind, host
    assert domain.detect_lookalike("accounts.google.com") == {}
    assert domain.detect_lookalike("paypal.com") == {}


def test_domain_structure_flags():
    codes = {f["code"] for f in domain.analyze_host("192.168.4.5")["flags"]}
    assert "ip_host" in codes
    assert domain.analyze_host("wikipedia.org")["flags"] == []
    assert domain.registered_domain("a.b.example.co.uk") == "example.co.uk"


def test_link_text_mismatch():
    urls = domain.extract_urls_from("", [{"href": "http://evil.xyz/l", "text": "www.paypal.com"}], [])
    assert urls[0]["mismatch"] and "evil.xyz" in urls[0]["mismatch_detail"]


def test_authentication_parsing():
    a = auth.inspect_authentication(email_parser.parse_raw_email(sample("01_paypal")))
    assert (a["spf"], a["dkim"], a["dmarc"]) == ("fail", "none", "fail") and a["any_fail"]
    ok = auth.inspect_authentication(email_parser.parse_raw_email(sample("04_legit")))
    assert ok["all_pass"] and not ok["any_fail"]
    assert auth.inspect_authentication(email_parser.parse_raw_email("just a body"))["available"] is False


def test_sender_identity():
    s = sender.analyze_sender_identity(email_parser.parse_raw_email(sample("01_paypal")))
    codes = {f["code"] for f in s["findings"]}
    assert {"display_name_brand_mismatch", "reply_to_mismatch"} <= codes
    assert sender.analyze_sender_identity(email_parser.parse_raw_email(sample("05_legit")))["findings"] == []
