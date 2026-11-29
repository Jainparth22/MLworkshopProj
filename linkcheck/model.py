"""Load the trained model, score a link and explain the score."""
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
from scipy import sparse

from .features import NUMERIC, ngram_text, numeric_values
from .popular import ranks
from .rules import is_well_known, warnings_for
from .urls import parse

MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "model.joblib"

VERDICTS = {
    "high": "High risk",
    "caution": "Be careful",
    "low": "No strong signs of phishing",
}


def design_matrix(vectorizer, scaler, urls):
    """Character n-grams followed by the scaled numeric features."""
    grams = vectorizer.transform([ngram_text(u) for u in urls])
    numbers = scaler.transform(np.array([numeric_values(u) for u in urls], dtype=float))
    return sparse.hstack([grams, sparse.csr_matrix(numbers)], format="csr")


@lru_cache(maxsize=1)
def load(path: str = str(MODEL_PATH)):
    # joblib files can run code when loaded. Only load models you trained yourself.
    return joblib.load(path)


def decide(score: float, thresholds: dict, strong_warning: bool, well_known: bool = False) -> str:
    """
    For a well-known site the model score is not used: the model judges only how a
    name looks, and popularity is better evidence. Strong warnings still apply.
    """
    if well_known:
        return "caution" if strong_warning else "low"
    if score >= thresholds["high"] or (strong_warning and score >= thresholds["caution"]):
        return "high"
    if score >= thresholds["caution"] or strong_warning:
        return "caution"
    return "low"


def _reasons(bundle, url, row, limit=3):
    """The features that push this site's score up or down the most."""
    model, vectorizer = bundle["model"], bundle["vectorizer"]
    contributions = row.multiply(model.coef_[0]).tocsr()
    grams = len(vectorizer.vocabulary_)
    values = numeric_values(url)
    ordered = sorted(zip(contributions.indices, contributions.data), key=lambda item: -abs(item[1]))

    raised, lowered, fragments = [], [], {True: [], False: []}
    for index, value in ordered:
        up = bool(value > 0)
        target = raised if up else lowered
        if value == 0 or len(target) >= limit:
            continue
        if index < grams:
            fragment = bundle["ngram_names"][index]
            text = fragment.strip("^$")
            # Overlapping fragments such as ".xyz" and "xyz$" say the same thing once.
            if any(text in seen or seen in text for seen in fragments[up]):
                continue
            fragments[up].append(text)
            where = " at the start" if fragment.startswith("^") else " at the end" if fragment.endswith("$") else ""
            target.append(f"the text '{text}'{where}")
        else:
            name, label = list(NUMERIC.items())[index - grams]
            raw = values[index - grams]
            if name in ("is_ip", "is_punycode", "shared_hosting"):
                if raw:  # the absence of a yes/no property is not a useful reason
                    target.append(label)
            else:
                target.append(f"{label} ({raw:.2f})" if isinstance(raw, float) else f"{label} ({raw})")
    return raised, lowered


def check(raw_url: str) -> dict:
    """Analyse one link. The link is never visited and nothing is stored."""
    url = parse(raw_url)
    bundle = load()
    row = design_matrix(bundle["vectorizer"], bundle["scaler"], [url])
    score = float(bundle["model"].predict_proba(row)[0, 1])
    warnings = warnings_for(url)
    well_known = is_well_known(url)
    verdict = decide(score, bundle["thresholds"], any(w.strong for w in warnings), well_known)
    raised, lowered = _reasons(bundle, url, row)
    return {
        "host": url.host,
        "site": url.domain,
        "verdict": verdict,
        "label": VERDICTS[verdict],
        "model_score": round(score, 3),
        "well_known_site": well_known,
        "popularity_rank": ranks().get(url.domain),
        "warnings": [{"code": w.code, "message": w.message} for w in warnings],
        "raised_score": raised,
        "lowered_score": lowered,
    }
