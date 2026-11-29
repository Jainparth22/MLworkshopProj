"""
Write the files the browser extension needs.

    python -m linkcheck.export_extension

model.json and suffixes.json are committed. popular.json is made only if the
popularity list is installed (python -m linkcheck.popular) and is not committed.
"""
import json
from pathlib import Path

import tldextract

from .features import NUMERIC
from .model import load
from .popular import ranks
from .rules import BRANDS, SHORTENERS

TARGET = Path(__file__).resolve().parent.parent / "extension"


def write(name, data):
    (TARGET / name).write_text(json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")


def main():
    bundle = load()
    vectorizer, scaler, model = bundle["vectorizer"], bundle["scaler"], bundle["model"]
    grams = len(vectorizer.vocabulary_)
    write("model.json", {
        "ngram_range": list(vectorizer.ngram_range),
        "ngrams": bundle["ngram_names"],
        "idf": [round(float(v), 5) for v in vectorizer.idf_],
        "ngram_weights": [round(float(v), 5) for v in model.coef_[0][:grams]],
        "numeric_names": list(NUMERIC),
        "numeric_mean": [float(v) for v in scaler.mean_],
        "numeric_scale": [float(v) for v in scaler.scale_],
        "numeric_weights": [float(v) for v in model.coef_[0][grams:]],
        "intercept": float(model.intercept_[0]),
        "thresholds": bundle["thresholds"],
        "brands": {brand: sorted(domains) for brand, domains in BRANDS.items()},
        "brand_order": list(BRANDS),  # sort_keys would otherwise change which brand is reported
        "shorteners": sorted(SHORTENERS),
    })

    options = {"suffix_list_urls": (), "cache_dir": None}
    public = set(tldextract.TLDExtract(**options).tlds)
    everything = set(tldextract.TLDExtract(include_psl_private_domains=True, **options).tlds)
    write("suffixes.json", {"public": sorted(public), "private": sorted(everything - public)})

    if ranks():
        write("popular.json", list(ranks()))
    print(f"wrote extension files to {TARGET} (popularity list: {len(ranks())} sites)")


if __name__ == "__main__":
    main()
