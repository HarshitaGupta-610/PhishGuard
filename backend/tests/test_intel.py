import json

import httpx

from app.config import get_settings
from app.intel import gemini, urlhaus, virustotal


def test_unavailable_without_keys_never_fabricates():
    for mod in (virustotal, urlhaus):
        r = mod.lookup("http://evil.example/x", "url")
        assert r.status == "unavailable" and r.malicious is None and r.data == {}


def test_virustotal_parsing(monkeypatch):
    monkeypatch.setattr(get_settings(), "virustotal_api_key", "test-key")
    seen = {}

    def handler(req: httpx.Request):
        seen["key"] = req.headers.get("x-apikey")
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20}}}})
    r = virustotal.lookup("http://vt-parse-test.example/a", "url", transport=httpx.MockTransport(handler))
    assert seen["key"] == "test-key" and r.status == "ok" and r.malicious is True and "7 malicious" in r.detail


def test_virustotal_404_and_429(monkeypatch):
    monkeypatch.setattr(get_settings(), "virustotal_api_key", "k")
    r = virustotal.lookup("http://nf.example/", "url", transport=httpx.MockTransport(lambda q: httpx.Response(404)))
    assert r.status == "not_found" and r.malicious is None
    r = virustotal.lookup("http://rl.example/", "url", transport=httpx.MockTransport(lambda q: httpx.Response(429)))
    assert r.status == "rate_limited"


def test_network_error_is_reported_not_hidden(monkeypatch):
    monkeypatch.setattr(get_settings(), "virustotal_api_key", "k")

    def boom(req):
        raise httpx.ConnectError("down")
    r = virustotal.lookup("http://neterr.example/", "url", transport=httpx.MockTransport(boom))
    assert r.status == "error" and r.malicious is None


def test_urlhaus_parsing(monkeypatch):
    monkeypatch.setattr(get_settings(), "urlhaus_api_key", "k")
    hit = httpx.MockTransport(lambda q: httpx.Response(200, json={"query_status": "ok", "url_status": "online", "threat": "malware_download", "tags": ["x"]}))
    r = urlhaus.lookup("http://uh-hit.example/m.exe", "url", transport=hit)
    assert r.status == "ok" and r.malicious is True
    miss = httpx.MockTransport(lambda q: httpx.Response(200, json={"query_status": "no_results"}))
    assert urlhaus.lookup("http://uh-miss.example/", "url", transport=miss).status == "not_found"


def test_gemini_unavailable_and_whitelist(monkeypatch):
    assert gemini.generate("hi")[1] == "unavailable"
    monkeypatch.setattr(get_settings(), "gemini_api_key", "k")
    payload = {"candidates": [{"content": {"parts": [{"text": json.dumps({"tools": ["check_domain_reputation", "rm_rf"], "rationale": "r"})}]}}]}
    real_client = httpx.Client
    monkeypatch.setattr(gemini.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(lambda q: httpx.Response(200, json=payload))))
    tools, why, status = gemini.suggest_extra_tools({}, ["check_domain_reputation"])
    assert tools == ["check_domain_reputation"] and status == "ok"
