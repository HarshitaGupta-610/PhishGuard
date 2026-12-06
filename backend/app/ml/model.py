"""Train / load / run the TF-IDF phishing classifier (Logistic Regression vs Naive Bayes)."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import GroupKFold, GroupShuffleSplit, cross_val_score
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

from ..config import BASE_DIR
from .dataset import load_training_data
from .preprocess import clean_text

ART_DIR = Path(__file__).parent / "artifacts"
MODEL_PATH = ART_DIR / "phishing_model.joblib"
METRICS_PATH = ART_DIR / "metrics.json"
_lock = threading.Lock()
_cache: dict = {}


def _pipeline(clf) -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(preprocessor=clean_text, ngram_range=(1, 2), min_df=2, max_df=0.9, sublinear_tf=True)),
        ("clf", clf),
    ])


def train_model(save: bool = True) -> dict:
    """Train both candidates, choose by cross-validated F1, evaluate on held-out *unseen templates*."""
    df, info = load_training_data(BASE_DIR / "data" / "external")
    groups = df["template"].astype(str)
    # Group split => test set contains templates never seen in training (harder, more honest than a random split)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=7)
    tr, te = next(gss.split(df, df["label"], groups))
    Xtr, ytr = df.iloc[tr]["text"], df.iloc[tr]["label"].to_numpy()
    Xte, yte = df.iloc[te]["text"], df.iloc[te]["label"].to_numpy()

    candidates = {
        "logistic_regression": _pipeline(LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000)),
        "naive_bayes": _pipeline(MultinomialNB(alpha=0.3)),
    }
    gtr = groups.iloc[tr]
    cv = {name: float(np.mean(cross_val_score(p, Xtr, ytr, groups=gtr, cv=GroupKFold(n_splits=4), scoring="f1")))
          for name, p in candidates.items()}  # group-aware CV: no template leakage between folds
    best = max(cv, key=cv.get)
    pipe = candidates[best].fit(Xtr, ytr)

    proba = pipe.predict_proba(Xte)[:, 1]
    pred = (proba >= 0.5).astype(int)
    cm = confusion_matrix(yte, pred, labels=[0, 1])
    metrics = {
        "model": best, "cv_f1_group": cv,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "train_rows": int(len(tr)), "test_rows": int(len(te)),
        "data": {**info, "note": "Mostly synthetic template data: scores are optimistic vs real-world mail."},
        "split": "group split by template (test templates unseen during training)",
        "accuracy": float(accuracy_score(yte, pred)),
        "precision": float(precision_score(yte, pred, zero_division=0)),
        "recall": float(recall_score(yte, pred, zero_division=0)),
        "f1": float(f1_score(yte, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(yte, proba)),
        "confusion_matrix": {"labels": ["legitimate", "phishing"], "matrix": cm.tolist(),
                             "tn": int(cm[0, 0]), "fp": int(cm[0, 1]), "fn": int(cm[1, 0]), "tp": int(cm[1, 1])},
    }
    if save:
        ART_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipe, MODEL_PATH)
        METRICS_PATH.write_text(json.dumps(metrics, indent=2))
        with _lock:
            _cache.clear()
    return metrics


def _load() -> Pipeline:
    with _lock:
        if "pipe" not in _cache:
            try:
                if not MODEL_PATH.exists():
                    raise FileNotFoundError
                _cache["pipe"] = joblib.load(MODEL_PATH)
            except Exception:  # missing, or pickled by an incompatible scikit-learn version: retrain locally
                _lock.release()
                try:
                    train_model(save=True)  # clears the cache under the lock
                finally:
                    _lock.acquire()
                _cache["pipe"] = joblib.load(MODEL_PATH)
        return _cache["pipe"]


def get_metrics() -> dict | None:
    _load()
    return json.loads(METRICS_PATH.read_text()) if METRICS_PATH.exists() else None


def predict(text: str, top_k: int = 8) -> dict:
    """Return phishing probability and the n-gram features that pushed the score up (explainability)."""
    pipe = _load()
    prob = float(pipe.predict_proba([text])[0, 1])
    terms: list[dict] = []
    clf = pipe.named_steps["clf"]
    vec = pipe.named_steps["tfidf"]
    x = vec.transform([text])
    if x.nnz:
        names = vec.get_feature_names_out()
        if hasattr(clf, "coef_"):
            w = clf.coef_[0]
        else:  # Naive Bayes: log-odds difference per feature
            w = clf.feature_log_prob_[1] - clf.feature_log_prob_[0]
        idx = x.indices
        contrib = x.data * w[idx]
        order = np.argsort(contrib)[::-1][:top_k]
        terms = [{"term": str(names[idx[i]]), "weight": round(float(contrib[i]), 4)} for i in order if contrib[i] > 0]
    return {"probability": prob, "model": get_metrics()["model"] if METRICS_PATH.exists() else "unknown", "top_terms": terms}
