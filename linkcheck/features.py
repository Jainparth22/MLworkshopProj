"""
Features computed from the registrable domain only, for example "example.co.uk".

Scheme, "www.", subdomains and path are deliberately ignored. In the training
data every legitimate link is "https://www.<site>" with no path, and almost no
legitimate address has another subdomain. A model that saw those parts learned
how the data was collected: it flagged mail.google.com and docs.github.com.
Subdomains, paths and ports are covered by the written warnings instead.
"""
import math
from collections import Counter

from .urls import ParsedURL

# name -> plain-language description used when explaining a result
NUMERIC = {
    "length": "length of the site name",
    "digit_ratio": "share of digits",
    "hyphens": "number of hyphens",
    "entropy": "how random the characters look",
    "longest_label": "length of the longest part",
    "is_ip": "the address is a bare IP number",
    "is_punycode": "contains non-Latin look-alike encoding",
    "shared_hosting": "hosted on a platform where anyone can create a site",
}


def ngram_text(url: ParsedURL) -> str:
    """The string the character n-grams are taken from, with start and end marks."""
    return f"^{url.domain}$"


def numeric_values(url: ParsedURL) -> list:
    host = url.domain
    counts = Counter(host)
    entropy = -sum(c / len(host) * math.log2(c / len(host)) for c in counts.values())
    return [
        len(host),
        sum(c.isdigit() for c in host) / len(host),
        host.count("-"),
        entropy,
        max(len(label) for label in host.split(".")),
        int(url.is_ip),
        int("xn--" in host),
        int(url.shared_hosting),
    ]
