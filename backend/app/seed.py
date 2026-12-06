"""Seed sample data by running the REAL agent pipeline over bundled fictional emails + generated variants."""
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from .agent.orchestrator import run_investigation
from .api.investigations import SAMPLES
from .database import SessionLocal
from .ml.dataset import generate_dataset
from .models import Investigation


def _variants(n: int) -> list[tuple[str, str]]:
    df = generate_dataset(n=400, seed=2026, label_noise=0).sample(n, random_state=5)
    out = []
    for _, row in df.iterrows():
        subj, _, body = row["text"].partition("\n")
        out.append((f"seed-variant-{row['template']}.txt", f"Subject: {subj}\n\n{body}"))
    return out


def seed_if_empty(n_variants: int = 14) -> int:
    with SessionLocal() as db:
        if db.scalar(select(func.count()).select_from(Investigation)):
            return 0
        rng = random.Random(11)
        items = [(f.name, f.read_text(encoding="utf-8", errors="replace")) for f in sorted(SAMPLES.glob("*"))] + _variants(n_variants)
        ids = []
        for name, raw in items:
            inv = Investigation(raw_email=raw, source="seed", filename=name, status="queued",
                                created_at=datetime.now(timezone.utc) - timedelta(days=rng.randint(0, 12), hours=rng.randint(0, 20)))
            db.add(inv)
            db.flush()
            ids.append(inv.id)
        db.commit()
    for i in ids:
        run_investigation(i, delay=0)
    return len(ids)
