"""The browser extension must answer the same as the Python package. Needs Node.js."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from linkcheck.model import check, load
from linkcheck.urls import InvalidURL

EXTENSION = Path(__file__).resolve().parent.parent / "extension"

LINKS = [
    "example.com", "https://www.Example.CO.UK/a?b=1", "https://mail.google.com/mail/u/0",
    "http://paypal.com.account-verify.xyz/login", "https://paypa1-secure.web.app", "https://google.com@evil-site.top/",
    "http://192.0.2.7:8080/x", "https://a.b.c.example.com/", "https://bit.ly/abc", "https://someone.github.io/page",
    "https://example.com/go?next=https://other.example", "https://xn--pple-43d.com/", "https://münchen.de/",
    "https://amazon-support-refund.ru/signin", "free-gift-claim-9912.top", "https://en.wikipedia.org/wiki/Phishing",
    "https://netflix-billing.update-account.info/", "https://gov.uk", "https://www.ck", "https://foo.bar.ck",
    "https://web.app", "https://something.unknowntld", "https://deep.sub.firebaseapp.com/x", "https://instagrarn.com/",
    "https://microsfot-online.net", "https://youtube.com:443/watch", "http://example.com:80/",
    "", "javascript:alert(1)", "ftp://example.com", "not a link", "localhost", "http://example.com:99999",
]

SCRIPT = """
import { readFileSync } from "node:fs";
import { createChecker } from "./linkcheck.js";
const read = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url)));
const check = createChecker(read("./model.json"), read("./suffixes.json"), []);
const out = JSON.parse(readFileSync(0, "utf-8")).map((link) => {
  try {
    const r = check(link);
    return { site: r.site, verdict: r.verdict, score: r.modelScore, warnings: r.warnings.map((w) => [w.code, w.message]) };
  } catch { return null; }
});
console.log(JSON.stringify(out));
"""


def python_answer(link):
    try:
        r = check(link)
    except InvalidURL:
        return None
    return {"site": r["site"], "verdict": r["verdict"], "score": r["model_score"],
            "warnings": [[w["code"], w["message"]] for w in r["warnings"]]}


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_extension_matches_python(tmp_path):
    for name in ("linkcheck.js", "model.json", "suffixes.json"):
        shutil.copy(EXTENSION / name, tmp_path / name)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "run.js").write_text(SCRIPT)
    done = subprocess.run(["node", "run.js"], cwd=tmp_path, input=json.dumps(LINKS), capture_output=True,
                          text=True, encoding="utf-8", check=True)
    for link, theirs in zip(LINKS, json.loads(done.stdout)):
        ours = python_answer(link)
        assert (ours is None) == (theirs is None), link
        if ours is None:
            continue
        assert theirs["score"] == pytest.approx(ours["score"], abs=2e-3), link
        assert {k: theirs[k] for k in ("site", "verdict", "warnings")} == \
               {k: ours[k] for k in ("site", "verdict", "warnings")}, link


def test_exported_model_is_current():
    exported = json.loads((EXTENSION / "model.json").read_text(encoding="utf-8"))
    bundle = load()
    assert exported["ngrams"] == bundle["ngram_names"], "run: python -m linkcheck.export_extension"
    assert exported["thresholds"] == pytest.approx(bundle["thresholds"])
