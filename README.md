# Phishing Link Checker

Paste a link and see warning signs of phishing: a model score for the site name plus plain-language rules. Web page, JSON API and command line. The link is **never opened** and **nothing is stored**.

This is a learning project. It misses many phishing links. A result with no warnings does **not** mean a link is safe.

## How it decides

1. **A model scores the site name** (the registrable domain, such as `example.co.uk`). Logistic regression over character fragments of the name plus 8 simple numbers. It can show which fragments moved the score.
2. **Written rules look at the whole link:** `@` tricks, bare IP numbers, brand names on unrelated sites, one-letter look-alikes, encoded look-alike characters, unusual ports, many subdomains, shorteners, shared hosting platforms, embedded redirect links, missing HTTPS.
3. **Verdict:** "High risk", "Be careful" or "No strong signs of phishing". Rules can only raise it.

Exception: for a short list of brands' own domains (in [`linkcheck/rules.py`](linkcheck/rules.py)) the model score is not used, because the training data holds almost no such names and the model misjudges them. The page says when this applies.

## The dataset has a trap

The data is [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset). In it, every legitimate link looks like `https://www.<site>` with no path.

A one-line rule, "anything not shaped like that is phishing", scores **99.5% accuracy** on this data. That rule has learned how the data was collected and would flag nearly every real link with a path.

So this project:

- ignores the scheme, `www.`, subdomains and path in the model;
- keeps one row per registrable domain, so no site is in both training and test data;
- checks hand-picked well-known addresses for false alarms.

Judging the whole host name instead scored higher on the test set (ROC AUC 0.91) but flagged 24 of 40 well-known addresses, including `mail.google.com` and `docs.github.com`.

## Results

Test set: 29,640 sites the model never saw, 9,871 of them phishing. All figures are in [`model/metrics.json`](model/metrics.json).

At a 0.5 threshold:

| Model | Accuracy | ROC AUC | Phishing caught | False alarms |
|---|---|---|---|---|
| Always "legitimate" | 66.7% | 0.500 | 0% | 0% |
| Logistic regression, 8 numbers | 79.5% | 0.758 | 41.4% | 1.5% |
| Gradient boosting, 8 numbers | 79.7% | 0.775 | 41.9% | 1.4% |
| **Logistic regression, fragments + numbers (used)** | **86.0%** | **0.892** | **63.2%** | **2.6%** |

At the thresholds the app uses (chosen on validation data):

| Verdict level | Phishing caught | False alarms |
|---|---|---|
| High risk | 57.5% | 0.9% |
| Be careful or higher | 67.5% | 5.2% |

These are the model's figures alone, without the written rules.

**Hand-picked addresses:** of 40 well-known legitimate ones, the model alone flags 17; the final verdict flags 4 (`github.com`, `gist.github.com`, `docs.github.com`, `irctc.co.in`). This list was looked at while designing the approach, so it is a smoke test, not an independent measure.

## Run it

Needs Python 3.12.

```bash
git clone https://github.com/Jainparth22/MLworkshopProj.git
cd MLworkshopProj
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Web page at http://127.0.0.1:5000:

```bash
flask --app "linkcheck.web:create_app" run
```

Command line (exit code 0: nothing found, 1: flagged, 2: bad input):

```bash
python -m linkcheck "http://paypal.com.account-verify.xyz/login"
```

API:

```bash
curl -H "Content-Type: application/json" -d '{"url":"https://example.com"}' http://127.0.0.1:5000/api/check
```

Docker:

```bash
docker build -t phishing-link-checker .
docker run --rm -p 8000:8000 phishing-link-checker
```

## Retrain

Download the dataset zip from the UCI page above, extract the CSV, then:

```bash
pip install -r requirements.txt
python -m linkcheck.train path/to/PhiUSIIL_Phishing_URL_Dataset.csv
```

This overwrites `model/model.joblib` and `model/metrics.json`. A `joblib` file can run code when loaded, so only load models you trained or trust.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Limits

- **Paths are not modelled.** A phishing page on an otherwise normal site passes.
- **Hacked legitimate sites** and brand-new clean-looking domains pass.
- No page content, certificate, domain age or reputation lookup.
- The brand list is short, and a brand word on an unrelated honest site raises a warning.
- Phishing is about a third of the test set. In real browsing it is far rarer, so a larger share of warnings would be false alarms.
- The data is from around 2023-2024. Phishing patterns change.
- No rate limiting; add it at the proxy or host if you deploy publicly.

## Origin

The idea began as a two-person college workshop project. This is a new implementation written from scratch, with different data, model and code.

## Data credit

PhiUSIIL Phishing URL Dataset, Arvind Prasad and Shalini Chandra, UCI Machine Learning Repository, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Paper: [doi:10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545). The trained model in `model/` is derived from it. The dataset itself is not included here.

## License

Code: MIT, see [LICENSE](LICENSE).
