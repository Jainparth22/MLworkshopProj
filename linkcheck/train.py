"""
Train on one pair of sources, then test on a source the model never sees.

    python -m linkcheck.train --ranking top-1m.csv.zip --phishing phishing-links-ACTIVE.txt \
                              --external PhiUSIIL_Phishing_URL_Dataset.csv

Training: legitimate = domains from the Tranco popularity ranking,
          phishing   = sites in Phishing.Database.
External: PhiUSIIL, both classes. It is never used to fit or tune anything.

One row per registrable domain. Phishing is the positive class.
"""
import argparse
import csv
import hashlib
import io
import json
import platform
import random
import zipfile
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .features import ngram_text, numeric_values
from .model import MODEL_PATH, design_matrix
from .urls import InvalidURL, parse

SEED = 42
SANITY = Path(__file__).with_name("sanity_hosts.txt")
LEVELS = {"high": 0.01, "caution": 0.05}  # false alarms allowed on validation


def parse_all(raws):
    """registrable domain -> one parsed example, skipping anything that is not a web address."""
    sites = {}
    for raw in raws:
        raw = raw.strip()
        if "://" in raw and not raw.lower().startswith(("http://", "https://")):
            continue
        try:
            url = parse(raw)
        except InvalidURL:
            continue
        sites.setdefault(url.domain, url)
    return sites


def read_ranking(path):
    with zipfile.ZipFile(path) as archive:
        with archive.open(archive.namelist()[0]) as handle:
            return [row[1] for row in csv.reader(io.TextIOWrapper(handle, "utf-8"))]


def read_external(path):
    csv.field_size_limit(10**7)
    with open(path, encoding="utf-8-sig", newline="") as handle:
        rows = [(row["URL"], row["label"]) for row in csv.DictReader(handle)]
    return (parse_all(u for u, label in rows if label == "0"),
            parse_all(u for u, label in rows if label == "1"))


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def rates(score_phishing, score_legit, threshold):
    caught = float(np.mean(score_phishing >= threshold))
    false_alarms = float(np.mean(score_legit >= threshold))
    precision = {}
    for share in (0.01, 0.001):  # how often a warning is right if phishing is this rare
        hits, misses = caught * share, false_alarms * (1 - share)
        precision[f"{share:.1%}"] = round(hits / (hits + misses), 4) if hits + misses else None
    return {"phishing_caught": round(caught, 4), "false_alarm_rate": round(false_alarms, 4),
            "precision_if_phishing_share_is": precision}


def auc(score_phishing, score_legit):
    y = np.r_[np.ones(len(score_phishing)), np.zeros(len(score_legit))]
    return round(float(roc_auc_score(y, np.r_[score_phishing, score_legit])), 4)


def train(ranking, phishing, external, output=MODEL_PATH, legit_sites=400000, phishing_sites=200000,
          max_features=40000, min_df=3):
    rng = random.Random(SEED)
    output = Path(output)

    legit = parse_all(read_ranking(ranking))
    with open(phishing, encoding="utf-8", errors="replace") as handle:
        bad = parse_all(line for line in handle if line.lower().startswith(("http://", "https://")))
    clash = set(legit) & set(bad)
    legit_names = sorted(set(legit) - clash)
    bad_names = sorted(set(bad) - clash)
    legit_names = rng.sample(legit_names, min(legit_sites, len(legit_names)))
    bad_names = rng.sample(bad_names, min(phishing_sites, len(bad_names)))
    urls = [legit[n] for n in legit_names] + [bad[n] for n in bad_names]
    y = np.r_[np.zeros(len(legit_names)), np.ones(len(bad_names))].astype(int)
    print(f"sites: {len(legit_names)} legitimate, {len(bad_names)} phishing, {len(clash)} in both (dropped)")

    index = np.arange(len(urls))
    train_i, rest = train_test_split(index, test_size=0.30, random_state=SEED, stratify=y)
    val_i, test_i = train_test_split(rest, test_size=0.50, random_state=SEED, stratify=y[rest])
    pick = lambda which: [urls[i] for i in which]
    parts = {"train": pick(train_i), "val": pick(val_i), "test": pick(test_i)}

    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=min_df,
                                 max_features=max_features, sublinear_tf=True, dtype=np.float32)
    vectorizer.fit([ngram_text(u) for u in parts["train"]])
    scaler = StandardScaler().fit(np.array([numeric_values(u) for u in parts["train"]], dtype=float))
    matrix = lambda items: design_matrix(vectorizer, scaler, items)
    x = {k: matrix(v) for k, v in parts.items()}

    candidates = {}
    for c in (0.3, 1.0, 3.0):
        model = LogisticRegression(C=c, max_iter=3000).fit(x["train"], y[train_i])
        candidates[c] = (roc_auc_score(y[val_i], model.predict_proba(x["val"])[:, 1]), model)
        print(f"C={c}: validation ROC AUC {candidates[c][0]:.4f}")
    best_c = max(candidates, key=lambda c: candidates[c][0])
    model = candidates[best_c][1]
    score = lambda items: model.predict_proba(matrix(items))[:, 1]

    val_score = score(parts["val"])
    thresholds = {name: float(np.quantile(val_score[y[val_i] == 0], 1 - rate, method="higher")) + 1e-9
                  for name, rate in LEVELS.items()}

    simple = LogisticRegression(max_iter=3000).fit(x["train"][:, -scaler.n_features_in_:], y[train_i])
    simple_score = lambda items: simple.predict_proba(matrix(items)[:, -scaler.n_features_in_:])[:, 1]

    seen = {urls[i].domain for i in np.r_[train_i, val_i]}
    ext_bad, ext_good = read_external(external)
    sources = {
        "same_sources_test": (
            [u for u, label in zip(parts["test"], y[test_i]) if label == 1],
            [u for u, label in zip(parts["test"], y[test_i]) if label == 0]),
        "unseen_source_test": (
            [u for n, u in sorted(ext_bad.items()) if n not in seen],
            [u for n, u in sorted(ext_good.items()) if n not in seen]),
    }

    results = {}
    for name, (positives, negatives) in sources.items():
        p, n = score(positives), score(negatives)
        results[name] = {
            "phishing_sites": len(positives), "legitimate_sites": len(negatives),
            "roc_auc": auc(p, n),
            "roc_auc_numbers_only_baseline": auc(simple_score(positives), simple_score(negatives)),
            **{level: rates(p, n, t) for level, t in thresholds.items()},
        }

    sanity = [parse(line.strip()) for line in SANITY.read_text(encoding="utf-8").splitlines()
              if line.strip() and not line.startswith("#")]
    flagged = [u.host for u, s in zip(sanity, score(sanity)) if s >= thresholds["caution"]]

    names = [None] * len(vectorizer.vocabulary_)
    for gram, position in vectorizer.vocabulary_.items():
        names[position] = gram
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "scaler": scaler, "model": model,
                 "thresholds": thresholds, "ngram_names": names}, output, compress=3)

    report = {
        "training_sources": {
            "legitimate": {"name": "Tranco ranking", "sha256": sha256(ranking)},
            "phishing": {"name": "Phishing.Database, active links", "sha256": sha256(phishing)},
        },
        "unseen_source": {"name": "PhiUSIIL (UCI 967), CC BY 4.0", "sha256": sha256(external)},
        "split": {"train": len(train_i), "validation": len(val_i), "test": len(test_i),
                  "sites_in_both_classes_dropped": len(clash)},
        "versions": {"python": platform.python_version(), "scikit_learn": sklearn.__version__},
        "chosen_C": best_c,
        "thresholds": {k: round(v, 4) for k, v in thresholds.items()},
        **results,
        "well_known_addresses": {"total": len(sanity), "flagged_by_model_alone": flagged},
    }
    (output.parent / "metrics.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--ranking", required=True, help="Tranco top-1m.csv.zip")
    parser.add_argument("--phishing", required=True, help="Phishing.Database phishing-links-ACTIVE.txt")
    parser.add_argument("--external", required=True, help="PhiUSIIL_Phishing_URL_Dataset.csv")
    args = parser.parse_args()
    print(json.dumps(train(args.ranking, args.phishing, args.external), indent=2))


if __name__ == "__main__":
    main()
