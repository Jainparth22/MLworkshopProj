import csv
import io
import socket
import zipfile

import pytest

from linkcheck import popular
from linkcheck.__main__ import main
from linkcheck.features import ngram_text, numeric_values
from linkcheck.model import check, decide
from linkcheck.rules import warnings_for
from linkcheck.train import parse_all, train
from linkcheck.urls import InvalidURL, parse
from linkcheck.web import create_app


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tried to use the network")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def codes(link):
    return {w.code for w in warnings_for(parse(link))}


def test_parse_splits_host_and_site():
    url = parse("HTTPS://WWW.Mail.Example.co.uk:8443/a?b=1")
    assert (url.host, url.domain, url.subdomain, url.port) == ("mail.example.co.uk", "example.co.uk", "mail", 8443)


def test_shared_platform_counts_each_user_as_its_own_site():
    url = parse("https://someone.web.app/login")
    assert url.domain == "someone.web.app" and url.shared_hosting


@pytest.mark.parametrize("bad", ["", "   ", "javascript:alert(1)", "ftp://example.com", "not a link",
                                 "localhost", "http://[oops", "http://example.com:99999", "a" * 3000])
def test_rejects_bad_input(bad):
    with pytest.raises(InvalidURL):
        parse(bad)


def test_model_ignores_everything_except_the_site_name():
    plain, noisy = parse("example.com"), parse("https://www.a.b.example.com:81/login?x=http://y")
    assert ngram_text(plain) == ngram_text(noisy)
    assert numeric_values(plain) == numeric_values(noisy)


@pytest.mark.parametrize("link, code", [
    ("https://google.com@evil.example/", "userinfo"),
    ("http://192.0.2.7/x", "ip-address"),
    ("https://paypal.com.account-check.example/", "brand-name"),
    ("https://paypa1-secure.example/", "look-alike"),
    ("https://xn--pple-43d.com/", "punycode"),
    ("https://example.com:8081/", "port"),
    ("https://a.b.c.example.com/", "many-subdomains"),
    ("https://bit.ly/abc", "shortener"),
    ("https://example.com/go?next=https://other.example", "redirect"),
    ("http://example.com", "no-https"),
])
def test_warnings(link, code):
    assert code in codes(link)


def test_brands_own_domains_do_not_warn():
    for link in ("https://paypal.com/signin", "https://mail.google.com", "https://aws.amazon.com"):
        assert not codes(link), link


def test_verdict_rules():
    t = {"high": 0.8, "caution": 0.4}
    assert decide(0.9, t, False) == "high"
    assert decide(0.5, t, False) == "caution"
    assert decide(0.5, t, True) == "high"
    assert decide(0.1, t, True) == "caution"
    assert decide(0.1, t, False) == "low"
    assert decide(0.9, t, False, well_known=True) == "low"
    assert decide(0.9, t, True, well_known=True) == "caution"


def test_committed_model_checks_links_without_any_network(no_network):
    risky = check("http://paypal.com.account-verify.xyz/login")
    assert risky["verdict"] == "high" and risky["raised_score"]
    assert check("https://mail.google.com/mail")["verdict"] == "low"


def test_reasons_only_name_properties_the_site_has():
    result = check("http://paypal.com.account-verify.xyz/login")
    reasons = " ".join(result["raised_score"] + result["lowered_score"])
    assert "anyone can create" not in reasons and "IP number" not in reasons


def test_web_page_and_api(no_network):
    client = create_app().test_client()
    assert client.get("/health").get_json() == {"status": "ok"}
    page = client.post("/", data={"url": "https://google.com@evil.example/"})
    assert page.status_code == 200 and b"Warning signs" in page.data
    assert "default-src 'none'" in page.headers["Content-Security-Policy"]
    assert client.post("/api/check", json={"url": "https://example.com"}).status_code == 200
    for body in ({}, {"url": 5}, [1]):
        assert client.post("/api/check", json=body).status_code == 400
    assert client.post("/", data={"url": "x" * 20000}).status_code == 413


def test_web_page_escapes_input():
    client = create_app().test_client()
    page = client.post("/", data={"url": '"><script>alert(1)</script>'})
    assert page.status_code == 400 and b"<script>" not in page.data


def test_command_line_exit_codes(capsys):
    assert main(["https://mail.google.com"]) == 0
    assert main(["http://192.0.2.7/x"]) == 1
    assert main(["not a link"]) == 2


def test_one_row_per_site_and_only_web_addresses():
    sites = parse_all(["https://a.site.com/x", "https://b.site.com/y", "ftp://other.com", "nonsense"])
    assert list(sites) == ["site.com"]


def write_sources(folder):
    names = [f"good{i}site.com" for i in range(200)]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("top-1m.csv", "".join(f"{i},{n}\n" for i, n in enumerate(names, 1)))
    (folder / "ranking.zip").write_bytes(buffer.getvalue())
    (folder / "phishing.txt").write_text(
        "".join(f"http://login-{i}-verify.xyz/a\n" for i in range(200)) + "ftp://ignored.example/x\n")
    with (folder / "external.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["URL", "label"])
        for i in range(200, 260):
            writer.writerow([f"https://www.good{i}site.com", 1])
            writer.writerow([f"http://login-{i}-verify.xyz/a", 0])
    return folder / "ranking.zip", folder / "phishing.txt", folder / "external.csv"


def test_training_tests_on_a_source_it_never_saw(tmp_path):
    report = train(*write_sources(tmp_path), output=tmp_path / "model.joblib", max_features=2000)
    assert (tmp_path / "model.joblib").exists()
    unseen = report["unseen_source_test"]
    assert unseen["phishing_sites"] == 60 and unseen["legitimate_sites"] == 60 and unseen["roc_auc"] > 0.95
    assert report["split"]["train"] == 280


def test_popular_sites_are_recognised_and_strong_warnings_still_apply(tmp_path, monkeypatch):
    listing = tmp_path / "popular.txt"
    listing.write_text("example.com\nqzxv-9913-login.top\n")
    monkeypatch.setenv("LINKCHECK_POPULAR", str(listing))
    popular.ranks.cache_clear()
    try:
        result = check("https://qzxv-9913-login.top/")
        assert result["well_known_site"] and result["popularity_rank"] == 2 and result["verdict"] == "low"
        assert check("https://google.com@qzxv-9913-login.top/")["verdict"] == "caution"
    finally:
        popular.ranks.cache_clear()


def test_top_sites_reads_the_ranking_archive():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("top-1m.csv", "1,google.com\n2,www.example.co.uk\n3,localhost\n4,third.org\n")
    assert popular.top_sites(buffer.getvalue(), top=3) == ["google.com", "example.co.uk", "third.org"]
