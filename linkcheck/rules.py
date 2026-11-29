"""
Hand-written warnings shown next to the model score.

They cover things the model does not see (subdomains, ports, "@" tricks,
redirect parameters, brand look-alikes). A warning can only raise the verdict.
"""
from typing import List, NamedTuple
from urllib.parse import parse_qs

from .popular import ranks
from .urls import ParsedURL


class Warning_(NamedTuple):
    code: str
    strong: bool   # strong warnings raise the verdict on their own
    message: str


SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly"}

# brand -> domains that really belong to it. Deliberately short; extend with care.
BRANDS = {
    "google": {"google.com", "google.co.in"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "microsoft": {"microsoft.com", "microsoftonline.com"},
    "apple": {"apple.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "paytm": {"paytm.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "onlinesbi": {"onlinesbi.sbi", "onlinesbi.com"},
}


def edit_distance(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, left in enumerate(a, 1):
        current = [i]
        for j, right in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[-1] + 1, previous[j - 1] + (left != right)))
        previous = current
    return previous[-1]


def is_official(url: ParsedURL) -> bool:
    return any(url.domain in official for official in BRANDS.values())


def is_well_known(url: ParsedURL) -> bool:
    """A brand's own domain, or one of the most popular sites (if the list is installed)."""
    return is_official(url) or url.domain in ranks()


def _brand_warnings(url: ParsedURL) -> List[Warning_]:
    if url.is_ip or is_well_known(url):
        return []
    words = set(url.host.replace("-", ".").split("."))
    for brand in BRANDS:
        if brand in words:
            return [Warning_("brand-name", True,
                             f"Mentions '{brand}' but the site is '{url.domain}', which is not on our list of its domains.")]
    for brand in BRANDS:
        if len(brand) < 6:
            continue  # short words are one letter away from too many ordinary words
        for word in sorted(words):
            if word != brand and edit_distance(word, brand) == 1:
                return [Warning_("look-alike", True, f"'{word}' differs from '{brand}' by one character.")]
    return []


def warnings_for(url: ParsedURL) -> List[Warning_]:
    found = []
    if url.has_userinfo:
        found.append(Warning_("userinfo", True, "Has '@' in the address. The real site is the part after it."))
    if url.is_ip:
        found.append(Warning_("ip-address", True, "Uses a bare IP number instead of a domain name."))
    if "xn--" in url.host:
        found.append(Warning_("punycode", True, "Uses encoded non-Latin characters that can imitate other letters."))
    found.extend(_brand_warnings(url))
    if url.port not in (None, 80, 443):
        found.append(Warning_("port", False, f"Uses an unusual port ({url.port})."))
    if url.subdomain.count(".") >= 2:
        found.append(Warning_("many-subdomains", False, f"Many subdomains. The actual site is '{url.domain}'."))
    if url.domain in SHORTENERS:
        found.append(Warning_("shortener", False, "Shortened link: the real destination is hidden."))
    if url.shared_hosting:
        found.append(Warning_("shared-hosting", False,
                              f"Hosted under '{url.suffix}', where anyone can create a site."))
    if url.typed_scheme and url.scheme == "http":
        found.append(Warning_("no-https", False, "Not encrypted (http)."))
    if any(v.lower().startswith(("http://", "https://", "//"))
           for values in parse_qs(url.query).values() for v in values):
        found.append(Warning_("redirect", False, "Carries another link inside it, which may redirect you."))
    return found
