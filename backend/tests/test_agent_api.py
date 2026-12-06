import io
import time

from tests.conftest import sample


def _run(client, raw, **kw):
    r = client.post("/api/investigations", json={"raw_email": raw, **kw})
    assert r.status_code == 202
    iid = r.json()["id"]
    for _ in range(50):  # background task completes synchronously under TestClient; poll defensively
        d = client.get(f"/api/investigations/{iid}").json()
        if d["status"] in ("completed", "failed"):
            return d
        time.sleep(0.1)
    raise AssertionError("investigation did not finish")


def test_phishing_sample_full_workflow(client):
    d = _run(client, sample("01_paypal"))
    assert d["status"] == "completed" and d["verdict"] == "phishing" and d["risk_score"] >= 70
    tools = [s["tool"] for s in d["steps"] if s["phase"] == "tool"]
    for t in ("parse_email", "analyze_content", "extract_urls", "analyze_domain", "check_email_authentication", "check_url_reputation", "calculate_risk", "generate_report"):
        assert t in tools, t
    assert any(s["phase"] == "plan" for s in d["steps"]) and any(s["phase"] == "reason" for s in d["steps"])
    rep = d["report"]
    assert rep["evidence"] and rep["phrases"] and rep["authentication"]["spf"] == "fail" and rep["explanation"]["source"] == "template"
    # intel keys are not configured -> must be reported as unavailable, never invented
    rep_intel = [i for u in rep["urls"] for i in u["intel"]]
    assert all(i["status"] == "unavailable" for i in rep_intel) and not any(e["kind"] == "intel" for e in rep["evidence"])
    assert any("threat-intelligence" in m.lower() for m in rep["missing_information"])


def test_legit_samples_are_legitimate(client):
    for name in ("04_legit", "05_legit", "08_legit"):
        d = _run(client, sample(name))
        assert d["verdict"] == "legitimate", (name, d["risk_score"])


def test_bec_attachment_and_bodyonly(client):
    assert _run(client, sample("02_ceo"))["verdict"] == "phishing"
    d = _run(client, sample("03_dhl"))
    assert d["verdict"] == "phishing" and any(e["category"] == "attachment" for e in d["report"]["evidence"])
    d = _run(client, sample("07_hdfc"))
    assert d["verdict"] in ("phishing", "suspicious")
    assert any("headers" in m.lower() for m in d["report"]["missing_information"])


def test_agent_reviews_ambiguous_case(client):
    d = _run(client, sample("06_ambiguous"))
    assert d["verdict"] in ("suspicious", "phishing", "legitimate")
    assert any(s["phase"] == "reason" and "Review" in s["detail"] for s in d["steps"])


def test_validation_and_upload_rules(client):
    assert client.post("/api/investigations", json={"raw_email": "   "}).status_code == 422
    assert client.post("/api/investigations", json={}).status_code == 422
    assert client.post("/api/investigations/upload", files={"file": ("x.exe", b"MZ")}).status_code == 415
    assert client.post("/api/investigations/upload", files={"file": ("x.eml", b"")}).status_code == 422
    r = client.post("/api/investigations/upload", files={"file": ("test.eml", io.BytesIO(sample("04_legit").encode()), "message/rfc822")})
    assert r.status_code == 202
    d = client.get(f"/api/investigations/{r.json()['id']}").json()
    assert d["source"] == "upload" and d["filename"] == "test.eml"
    assert client.get("/api/investigations/nope").status_code == 404


def test_list_filter_search_and_exports(client):
    _run(client, sample("01_paypal"))
    r = client.get("/api/investigations", params={"verdict": "phishing", "q": "paypa1", "sort": "risk_score"}).json()
    assert r["total"] >= 1 and all(i["verdict"] == "phishing" for i in r["items"])
    iid = r["items"][0]["id"]
    assert client.get(f"/api/investigations/{iid}/report").json()["verdict"] == "phishing"
    md = client.get(f"/api/investigations/{iid}/report", params={"format": "md"})
    assert "# PhishGuard report" in md.text and "attachment" in md.headers["content-disposition"]
    assert client.get("/api/investigations", params={"sort": "bogus"}).status_code == 422


def test_sse_stream_emits_steps_then_ends(client):
    iid = _run(client, sample("04_legit"))["id"]
    with client.stream("GET", f"/api/investigations/{iid}/events") as r:
        body = "".join(r.iter_text())
    assert "data:" in body and '"status": "completed"' in body and "event: end" in body


def test_delete(client):
    iid = _run(client, sample("04_legit"))["id"]
    assert client.delete(f"/api/investigations/{iid}").status_code == 204
    assert client.get(f"/api/investigations/{iid}").status_code == 404


def test_dashboard_graph_samples_settings(client):
    s = client.get("/api/dashboard/stats").json()
    assert s["total"] >= 1 and set(s["verdicts"]) == {"phishing", "suspicious", "legitimate"} and len(s["trend"]) == 14 and s["model"]["f1"] > 0
    g = client.get("/api/threat-intel/graph").json()
    assert g["nodes"] and any(n["type"] == "email" for n in g["nodes"]) and any(n["type"] == "domain" for n in g["nodes"])
    assert len(client.get("/api/samples").json()) == 8 and "raw_email" in client.get("/api/samples/01_paypal_credential_phish").json()
    st = client.get("/api/settings").json()
    assert {i["id"]: i["configured"] for i in st["integrations"]} == {"virustotal": False, "urlhaus": False, "gemini": False}
    assert client.post("/api/settings/test/virustotal").json()["ok"] is False
    assert client.get("/api/model/metrics").json()["confusion_matrix"]["matrix"]


def test_preferences_roundtrip_and_validation(client):
    p = client.get("/api/settings/preferences").json()
    assert p["threshold_phishing"] == 70
    assert client.put("/api/settings/preferences", json={**p, "threshold_suspicious": 80}).status_code == 422
    ok = client.put("/api/settings/preferences", json={**p, "max_url_lookups": 3}).json()
    assert ok["max_url_lookups"] == 3
    client.put("/api/settings/preferences", json=p)


def test_indicator_lookup(client):
    r = client.post("/api/threat-intel/lookup", json={"indicator": "http://paypa1-login.top/verify"}).json()
    assert r["kind"] == "url" and r["analysis"]["lookalike"]["brand"] == "paypal"
    assert {i["provider"] for i in r["url_intel"]} == {"virustotal", "urlhaus"}  # explicit per-provider rows, never empty
    assert all(i["status"] == "unavailable" for i in r["url_intel"] + r["domain_intel"])
    assert r["risk"]["verdict"] in ("suspicious", "phishing") and any(n["type"] == "brand" for n in r["graph"]["nodes"])
    assert client.post("/api/threat-intel/lookup", json={"indicator": "not a domain!!"}).status_code == 422
    assert client.get("/api/threat-intel/lookups").json()
