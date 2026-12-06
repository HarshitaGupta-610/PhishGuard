import json

from app.ml import model
from app.reasoning import fuzzy, predicates, scoring
from app.reasoning.evidence import Evidence


def test_forward_chaining_derives_and_explains():
    facts, derived = predicates.forward_chain({"urgent_language": "", "requests_credentials": "", "link_text_mismatch": ""})
    assert "credential_harvest_attempt" in facts
    d = next(x for x in derived if x["conclusion"] == "credential_harvest_attempt")
    assert "credential_phishing_pattern" in d["because"]


def test_negation_rule_and_no_double_points():
    facts, derived = predicates.forward_chain({"auth_all_pass": "", "ml_low": ""})
    assert "consistent_legitimate" in facts
    f2, d2 = predicates.forward_chain({"auth_all_pass": "", "ml_low": "", "link_to_lookalike_domain": ""})
    assert "consistent_legitimate" not in f2
    _, d3 = predicates.forward_chain({"urgent_language": "", "requests_credentials": "", "link_text_mismatch": "", "link_to_lookalike_domain": ""})
    assert sum(1 for d in d3 if d["conclusion"] == "credential_harvest_attempt" and d["points"] > 0) == 1


def test_fuzzy_monotonic_and_missing_vars():
    low = fuzzy.infer({"ml": 0.02, "urgency": 0.0, "domain_similarity": 0.0})["score"]
    high = fuzzy.infer({"ml": 0.99, "urgency": 0.9, "domain_similarity": 0.95})["score"]
    assert low < 30 < 80 < high
    r = fuzzy.infer({"ml": 0.99, "auth_failure": None})
    assert "auth_failure" not in r["measured"]


def test_scoring_thresholds_and_intel_floor():
    ev = [Evidence("a", "t", "c", "x", "y", "high", 60)]
    s = scoring.compute(ev, 0.9, 85, {"a": True}, False, False)
    assert s["verdict"] == "phishing"
    low = scoring.compute([], 0.01, 10, {"a": True}, False, False)
    assert low["verdict"] == "legitimate" and low["score"] < 15
    floor = scoring.compute([], 0.0, 0, {"a": False}, True, False)
    assert floor["score"] >= 92 and floor["verdict"] == "phishing"


def test_model_trains_and_discriminates(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "ART_DIR", tmp_path)
    monkeypatch.setattr(model, "MODEL_PATH", tmp_path / "m.joblib")
    monkeypatch.setattr(model, "METRICS_PATH", tmp_path / "metrics.json")
    m = model.train_model(save=True)
    for k in ("precision", "recall", "f1", "confusion_matrix", "roc_auc"):
        assert k in m
    assert m["f1"] > 0.7 and m["roc_auc"] > 0.8
    assert json.loads((tmp_path / "metrics.json").read_text())["model"] == m["model"]
    bad = model.predict("Urgent: verify your account\nDear customer your account will be suspended click here http://x-login.xyz")
    good = model.predict("Meeting reminder\nHi Sam, sprint review tomorrow at 3. Agenda attached. Thanks")
    assert bad["probability"] > 0.8 > 0.2 > good["probability"] and bad["top_terms"]
