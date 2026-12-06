"""Text normalisation shared by training and inference (must stay identical)."""
import re

from nltk.stem import PorterStemmer  # rule-based stemmer: needs no corpus download

_stem = PorterStemmer()
_URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_TAG = re.compile(r"<[^>]+>")
_NUM = re.compile(r"\b\d[\d,.:/-]*\b")
_TOKEN = re.compile(r"[a-z][a-z']+")

STOP = set("""a an and are as at be by for from has have he her his i if in is it its me my of on or our she so that the their
them they this to was we were will with you your yours about all also am any been but can do does had how into just more no not
now only other out over than then there these those up us what when which who would""".split())


def clean_text(text: str) -> str:
    """Lowercase, mask URLs/emails/numbers (kept as tokens: they are signal), strip HTML, stem, drop stopwords."""
    t = _TAG.sub(" ", text or "")
    t = _URL.sub(" urltoken ", t)
    t = _EMAIL.sub(" emailtoken ", t)
    t = _NUM.sub(" numtoken ", t.lower())
    toks = [w for w in _TOKEN.findall(t) if w not in STOP and len(w) > 1]
    return " ".join(_stem.stem(w) for w in toks)
