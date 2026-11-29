"""Turn user input into the parts we analyse. Nothing here touches the network."""
import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

# suffix_list_urls=() uses the Public Suffix List shipped with the package, so
# analysing a link never causes a network request.
# cache_dir=None: nothing is written to disk either.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

MAX_LENGTH = 2048


class InvalidURL(ValueError):
    pass


@dataclass(frozen=True)
class ParsedURL:
    scheme: str
    typed_scheme: bool
    host: str          # lower case, ASCII (punycode), without a leading "www."
    port: object       # int or None
    path: str
    query: str
    has_userinfo: bool
    is_ip: bool
    subdomain: str
    domain: str        # registrable domain, e.g. "example.co.uk" or "name.web.app"
    suffix: str
    shared_hosting: bool  # the suffix is a platform where anyone can create a site


def parse(raw: str) -> ParsedURL:
    text = (raw or "").strip()
    if not text:
        raise InvalidURL("Enter a link to check.")
    if len(text) > MAX_LENGTH:
        raise InvalidURL(f"Links longer than {MAX_LENGTH} characters are not supported.")
    if any(c.isspace() or ord(c) < 32 for c in text):
        raise InvalidURL("A link cannot contain spaces or control characters.")

    typed_scheme = "://" in text
    try:
        parts = urlsplit(text if typed_scheme else "http://" + text)
        port = parts.port
        host = (parts.hostname or "").rstrip(".")
    except ValueError as error:
        raise InvalidURL("That is not a valid link.") from error
    if parts.scheme not in ("http", "https"):
        raise InvalidURL("Only http and https links can be checked.")

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise InvalidURL("That domain name is not valid.") from error
        if "." not in host or not all(c.isalnum() or c in "-._" for c in host):
            raise InvalidURL("That does not look like a web address.")
        if host.startswith("www.") and host.count(".") >= 2:
            host = host[4:]

    found = _extract(host)
    domain = host if is_ip else (found.top_domain_under_public_suffix or host)
    return ParsedURL(
        scheme=parts.scheme, typed_scheme=typed_scheme, host=host, port=port,
        path=parts.path, query=parts.query, has_userinfo="@" in parts.netloc,
        is_ip=is_ip, subdomain="" if is_ip else found.subdomain, domain=domain,
        suffix="" if is_ip else found.suffix,
        shared_hosting=not is_ip and found.is_private,
    )
