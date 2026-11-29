# Phishing Link Checker

Paste a link and see warning signs of phishing, with reasons. Browser extension, web page, JSON API and command line. The link is **never opened** and **nothing is stored**. The extension runs the model on your device.

This is a learning project. It misses a large share of phishing links. A result with no warnings does **not** mean a link is safe.

## How it decides

1. **A model scores the site name** (the registrable domain, such as `example.co.uk`): logistic regression over character fragments plus 8 simple numbers.
2. **Written rules look at the whole link:** `@` tricks, bare IP numbers, brand names on unrelated sites, one-letter look-alikes, encoded look-alike characters, unusual ports, many subdomains, shorteners, shared hosting, embedded redirect links, missing HTTPS.
3. **Popular sites:** for the 10,000 most popular sites (and a few brands' own domains) the model score is not used. Rules still apply.
4. **Verdict:** "High risk", "Be careful" or "No strong signs of phishing".

## Results on a source the model never saw

Training: legitimate site names from the [Tranco](https://tranco-list.eu) ranking, phishing site names from [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database). Test: [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), a separate dataset used for nothing else. One row per site. Thresholds were chosen on validation data from the training sources.

Model alone ([`model/metrics.json`](model/metrics.json)):

| | Same sources, held-out sites | Unseen source |
|---|---|---|
| ROC AUC | 0.907 | **0.792** |
| ROC AUC, 8 numbers only (baseline) | 0.779 | 0.669 |
| High risk: phishing caught / false alarms | 59.8% / 1.1% | **47.5% / 1.2%** |
| Be careful or higher | 69.9% / 5.1% | **55.6% / 7.2%** |

Full app (model, rules and popularity list) on the unseen source ([`model/final_verdict.json`](model/final_verdict.json)):

| Verdict | Phishing caught | False alarms |
|---|---|---|
| High risk | 48.2% | 1.1% |
| Be careful or higher | 56.5% | 6.7% |

**In real browsing phishing is rare, so most warnings would be false.** With the model's "High risk" rates, if 1 link in 100 were phishing, about 29% of "High risk" results would be right; at 1 in 1,000, about 4%.

The popularity list waves through 0.3% of the phishing sites in the unseen source (pages hosted on very popular services).

## What did not work

**1. A model that looked good only on its own data.** The first version trained and tested on PhiUSIIL and reported 0.9% and 5% false alarms. On a source it had not seen, the same thresholds gave **12% and 25%**. Testing on a held-out part of one source did not show this.

**2. Reading whole links.** Using Common Crawl pages as legitimate examples, models scored 0.997 to 0.999 on held-out sites and then flagged about **97% of legitimate sites** from the unseen source, with or without paths: the sample covered only 5,400 sites, and they learned that anything else was phishing. See [`experiments/whole_link.py`](experiments/whole_link.py).

**3. Shortcuts in a dataset.** In PhiUSIIL every legitimate link is `https://www.<site>` with no path. A one-line rule using only that scores 99.5% accuracy.

The change that helped was many more legitimate site names (400,000), with the model kept to the site name. Its ranking quality on unseen data is about the same as the first version's (AUC 0.79 and 0.81, measured on different test sets, so only roughly comparable); what improved is that **its false-alarm rates hold up on a new source**.

## Browser extension

Works in Chrome and Edge. Nothing is sent anywhere.

1. For the popularity list: `python -m linkcheck.popular` then `python -m linkcheck.export_extension`. Optional.
2. Open `chrome://extensions`, turn on Developer mode, choose **Load unpacked**, pick the `extension` folder.
3. Click the icon to check the current page, or right-click any link and choose **Check this link for phishing signs**.

It asks for `activeTab` and `contextMenus` only: no access to your browsing history or page contents.

A test checks that the extension and the Python code give the same site, verdict and warnings.

## Run the web app

Needs Python 3.12.

```bash
git clone https://github.com/Jainparth22/MLworkshopProj.git
cd MLworkshopProj
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m linkcheck.popular        # optional popularity list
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

Docker (downloads the popularity list while building):

```bash
docker build -t phishing-link-checker .
docker run --rm -p 8000:8000 phishing-link-checker
```

## Retrain

Download `top-1m.csv.zip` from Tranco, `phishing-links-ACTIVE.txt` from Phishing.Database and the CSV from the PhiUSIIL page, then:

```bash
python -m linkcheck.train --ranking top-1m.csv.zip --phishing phishing-links-ACTIVE.txt --external PhiUSIIL_Phishing_URL_Dataset.csv
python -m linkcheck.export_extension
```

Both lists change daily, so a retrain gives slightly different figures. Hashes of the files used are in `model/metrics.json`. A `joblib` file can run code when loaded, so only load models you trained or trust.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The extension comparison needs Node.js and is skipped without it.

## Limits

- Paths and page contents are not modelled. A phishing page on a normal-looking or hacked site passes.
- No certificate, domain-age or reputation lookups.
- "Popular" is not the same as "safe".
- The brand list is short, and a brand word on an unrelated honest site raises a warning.
- Training names carry noise: a popularity ranking contains some bad sites.
- The data is a snapshot. Phishing changes.
- No rate limiting; add it at the proxy or host if you deploy publicly.

## Origin

The idea began as a two-person college workshop project. This is a new implementation written from scratch, with different data, model and code.

## Data and licences

- **Tranco** (Le Pochat et al., NDSS 2019) combines rankings under different licences, including non-commercial ones. The list itself is not in this repository. Treat the trained model as **non-commercial**.
- **Phishing.Database** by Mitchell Krog and contributors, MIT licence.
- **PhiUSIIL**, Arvind Prasad and Shalini Chandra, CC BY 4.0, [doi:10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545). Used for testing.
- **Public Suffix List** (in `extension/suffixes.json`), Mozilla Public License 2.0.

Code: MIT, see [LICENSE](LICENSE).
