"""
Train, compare and save the model.

    python -m linkcheck.train path/to/PhiUSIIL_Phishing_URL_Dataset.csv

Phishing is the positive class. (In the dataset file, label 0 means phishing.)
"""
import argparse
import csv
import hashlib
import json
import platform
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

from .features import ngram_text, numeric_values
from .model import MODEL_PATH, decide, design_matrix
from .rules import is_official, warnings_for
from .urls import InvalidURL, parse

SEED = 42
SANITY = Path(__file__).with_name("sanity_hosts.txt")


def read_rows(path):
    csv.field_size_limit(10**7)
    with open(path, encoding="utf-8-sig", newline="") as handle:
        return [(row["URL"], int(row["label"] == "0")) for row in csv.DictReader(handle)]


def unique_hosts(rows):
    """One example per registrable domain. Domains that appear with both labels are dropped."""
    labels, parsed, rejected = defaultdict(set), {}, 0
    for raw, is_phishing in rows:
        try:
            url = parse(raw)
        except InvalidURL:
            rejected += 1
            continue
        labels[url.domain].add(is_phishing)
        parsed[url.domain] = url
    hosts = sorted(h for h, found in labels.items() if len(found) == 1)
    stats = {"rows": len(rows), "rejected": rejected, "conflicting_sites": len(labels) - len(hosts),
             "unique_sites": len(hosts)}
    return [parsed[h] for h in hosts], np.array([next(iter(labels[h])) for h in hosts]), stats


def split_by_site(urls, y):
    """70/15/15, keeping every address of one registrable domain in the same part."""
    groups = np.array([u.domain for u in urls])
    index = np.arange(len(urls))
    first = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
    train, rest = next(first.split(index, y, groups))
    second = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED)
    val, test = next(second.split(rest, y[rest], groups[rest]))
    return train, rest[val], rest[test]


def metrics(y, score, threshold=0.5):
    predicted = (score >= threshold).astype(int)
    negatives = y == 0
    return {
        "accuracy": round(float(accuracy_score(y, predicted)), 4),
        "precision": round(float(precision_score(y, predicted, zero_division=0)), 4),
        "recall": round(float(recall_score(y, predicted, zero_division=0)), 4),
        "f1": round(float(f1_score(y, predicted, zero_division=0)), 4),
        "false_alarm_rate": round(float(predicted[negatives].mean()), 4),
        "roc_auc": round(float(roc_auc_score(y, score)), 4),
    }


def threshold_for_false_alarms(y, score, rate):
    """Lowest threshold that flags at most `rate` of legitimate validation hosts."""
    return float(np.quantile(score[y == 0], 1 - rate, method="higher")) + 1e-9


def shortcut_check(rows):
    """What a trivial rule scores if scheme, www and path are allowed as evidence."""
    y = np.array([label for _, label in rows])
    looks_collected = []
    for raw, _ in rows:
        try:
            p = urlsplit(raw)
            looks_collected.append(p.scheme == "https" and p.netloc.startswith("www.") and p.path in ("", "/"))
        except ValueError:
            looks_collected.append(False)
    predicted = (~np.array(looks_collected)).astype(float)
    return metrics(y, predicted)


def train(dataset, output=MODEL_PATH, max_features=40000):
    dataset, output = Path(dataset), Path(output)
    rows = read_rows(dataset)
    urls, y, data_stats = unique_hosts(rows)
    train_i, val_i, test_i = split_by_site(urls, y)
    pick = lambda index: [urls[i] for i in index]
    parts = {"train": pick(train_i), "val": pick(val_i), "test": pick(test_i)}
    y_train, y_val, y_test = y[train_i], y[val_i], y[test_i]
    print(data_stats)
    print("split:", {k: len(v) for k, v in parts.items()})

    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3,
                                 max_features=max_features, sublinear_tf=True, dtype=np.float32)
    vectorizer.fit([ngram_text(u) for u in parts["train"]])
    numbers = {k: np.array([numeric_values(u) for u in v], dtype=float) for k, v in parts.items()}
    scaler = StandardScaler().fit(numbers["train"])
    x = {k: design_matrix(vectorizer, scaler, v) for k, v in parts.items()}

    # Choose the regularisation strength on validation data only.
    candidates = {}
    for c in (1.0, 4.0, 16.0):
        model = LogisticRegression(C=c, max_iter=3000).fit(x["train"], y_train)
        candidates[c] = (roc_auc_score(y_val, model.predict_proba(x["val"])[:, 1]), model)
        print(f"C={c}: validation ROC AUC {candidates[c][0]:.4f}")
    best_c = max(candidates, key=lambda c: candidates[c][0])
    model = candidates[best_c][1]

    scaled = {k: scaler.transform(v) for k, v in numbers.items()}
    simple = LogisticRegression(max_iter=3000).fit(scaled["train"], y_train)
    boosted = HistGradientBoostingClassifier(random_state=SEED).fit(numbers["train"], y_train)

    comparison = {
        "Always legitimate": metrics(y_test, np.zeros(len(y_test))),
        "Logistic regression, 8 numbers": metrics(y_test, simple.predict_proba(scaled["test"])[:, 1]),
        "Gradient boosting, 8 numbers": metrics(y_test, boosted.predict_proba(numbers["test"])[:, 1]),
        "Logistic regression, n-grams + numbers (used)": metrics(y_test, model.predict_proba(x["test"])[:, 1]),
    }

    val_score = model.predict_proba(x["val"])[:, 1]
    test_score = model.predict_proba(x["test"])[:, 1]
    thresholds = {"high": threshold_for_false_alarms(y_val, val_score, 0.01),
                  "caution": threshold_for_false_alarms(y_val, val_score, 0.05)}
    at_thresholds = {name: metrics(y_test, test_score, value) for name, value in thresholds.items()}

    sanity = [parse(line.strip()) for line in SANITY.read_text(encoding="utf-8").splitlines()
              if line.strip() and not line.startswith("#")]
    sanity_score = model.predict_proba(design_matrix(vectorizer, scaler, sanity))[:, 1]
    flagged, model_alone = {}, []
    for url, score in zip(sanity, sanity_score):
        strong = any(w.strong for w in warnings_for(url))
        if score >= thresholds["caution"]:
            model_alone.append(url.host)
        verdict = decide(float(score), thresholds, strong, is_official(url))
        if verdict != "low":
            flagged[url.host] = verdict

    names = [None] * len(vectorizer.vocabulary_)
    for gram, index in vectorizer.vocabulary_.items():
        names[index] = gram
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "scaler": scaler, "model": model,
                 "thresholds": thresholds, "ngram_names": names}, output, compress=3)

    report = {
        "dataset": {"name": "PhiUSIIL Phishing URL Dataset (UCI id 967), CC BY 4.0",
                    "sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(), **data_stats},
        "split": {"train": len(y_train), "validation": len(y_val), "test": len(y_test),
                  "test_phishing": int(y_test.sum()), "unit": "one row per registrable domain, so no site is in two parts"},
        "versions": {"python": platform.python_version(), "scikit_learn": sklearn.__version__},
        "chosen_C": best_c,
        "test_results_at_0.5": comparison,
        "thresholds": {k: round(v, 4) for k, v in thresholds.items()},
        "test_results_at_thresholds": at_thresholds,
        "shortcut_rule_on_raw_urls": shortcut_check(rows),
        "sanity_hosts": {"total": len(sanity), "flagged_by_model_alone": model_alone,
                         "flagged_in_final_verdict": flagged},
    }
    (output.parent / "metrics.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("dataset", help="path to PhiUSIIL_Phishing_URL_Dataset.csv")
    args = parser.parse_args()
    print(json.dumps(train(args.dataset), indent=2))


if __name__ == "__main__":
    main()
