"""
Why the model does not read whole links.

Trains on Common Crawl pages (legitimate) and Phishing.Database links
(phishing), then tests on held-out sites from those sources and on PhiUSIIL,
which none of the models see.

    python experiments/sample_commoncrawl.py data/commoncrawl
    python experiments/whole_link.py data/commoncrawl/urls.txt phishing-links-ACTIVE.txt PhiUSIIL.csv
"""
import csv
import random
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from linkcheck.urls import InvalidURL, parse  # noqa: E402

rng = random.Random(42)


def parsed(raws):
    for raw in raws:
        raw = raw.strip()
        if raw.lower().startswith(("http://", "https://")):
            try:
                yield parse(raw)
            except InvalidURL:
                pass


def path_of(url):
    return (url.path or "/") + ("?" + url.query if url.query else "")


def capped(urls, per_site):
    by_site = defaultdict(dict)
    for url in urls:
        by_site[url.domain][(url.host, path_of(url))] = url
    out = []
    for site in sorted(by_site):
        found = list(by_site[site].values())
        out += rng.sample(found, min(per_site, len(found)))
    return out


def main(crawl_file, phishing_file, external_file):
    read = lambda name: Path(name).read_text(encoding="utf-8", errors="replace").splitlines()
    legit = capped(parsed(read(crawl_file)), 20)
    legit += [parse(site) for site in sorted({u.domain for u in legit}) if "." in site]  # home pages
    phish = capped(parsed(read(phishing_file)), 2)
    both = {u.domain for u in legit} & {u.domain for u in phish}
    legit = [u for u in legit if u.domain not in both]
    phish = [u for u in phish if u.domain not in both]
    rng.shuffle(phish)
    phish = phish[:3 * len(legit)]
    urls = legit + phish
    y = np.array([0] * len(legit) + [1] * len(phish))
    train, test = next(GroupShuffleSplit(1, test_size=0.2, random_state=42).split(
        urls, y, [u.domain for u in urls]))
    print(f"legitimate {len(legit)} links from {len({u.domain for u in legit})} sites, phishing {len(phish)}")

    csv.field_size_limit(10**7)
    with open(external_file, encoding="utf-8-sig", newline="") as handle:
        rows = [(r["URL"], r["label"]) for r in csv.DictReader(handle)]
    seen = {urls[i].domain for i in train}
    external = {}
    for label, code in ((1, "0"), (0, "1")):  # in PhiUSIIL, 0 means phishing
        found = [u for u in capped(parsed(u for u, c in rows if c == code), 1) if u.domain not in seen]
        external[label] = rng.sample(found, min(20000, len(found)))

    site = lambda u: f"^{u.domain}$"
    host = lambda u: f"^{u.host}$"
    path = lambda u: f"^{path_of(u)[:200]}$"
    for name, parts in (("site name only", [site]), ("full host", [host]),
                        ("site name + path", [site, path]), ("host + path", [host, path])):
        vectorizers, columns = [], []
        for take in parts:
            v = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=5, max_features=40000,
                                sublinear_tf=True, dtype=np.float32)
            columns.append(v.fit_transform([take(urls[i]) for i in train]))
            vectorizers.append((v, take))
        model = LogisticRegression(max_iter=3000, class_weight="balanced").fit(
            sparse.hstack(columns, "csr"), y[train])
        score = lambda items: model.predict_proba(
            sparse.hstack([v.transform([take(u) for u in items]) for v, take in vectorizers], "csr"))[:, 1]

        held = score([urls[i] for i in test])
        threshold = np.quantile(held[y[test] == 0], 0.95)  # 5% false alarms on held-out sites
        bad, good = score(external[1]), score(external[0])
        labels = np.r_[np.ones(len(bad)), np.zeros(len(good))]
        print(f"{name:18} held-out AUC {roc_auc_score(y[test], held):.3f} | unseen source AUC "
              f"{roc_auc_score(labels, np.r_[bad, good]):.3f}, catches {(bad > threshold).mean():.1%}, "
              f"false alarms {(good > threshold).mean():.1%}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
