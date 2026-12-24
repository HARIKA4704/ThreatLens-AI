"""URL validation/normalisation and lexical feature extraction.

IMPORTANT: nothing here ever connects to the URL. Features come from the text only.
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

import idna
import tldextract

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "update", "secure", "account", "banking", "confirm",
    "password", "wallet", "suspend", "unlock", "billing", "invoice", "recover", "authenticate",
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink",
}
SUSPICIOUS_TLDS = {
    "zip", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "support", "icu", "country", "buzz",
}
BRANDS = (
    "paypal", "apple", "google", "microsoft", "amazon", "facebook", "netflix", "instagram",
    "whatsapp", "sbi", "hdfc", "icici", "paytm", "dhl", "fedex", "linkedin",
)
_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}

FEATURE_NAMES = [
    "url_length", "domain_length", "path_length", "num_dots", "num_hyphens", "num_special_chars",
    "num_digits", "digit_ratio_domain", "domain_entropy", "has_ip", "uses_https",
    "suspicious_keyword_count", "is_shortener", "num_subdomains", "has_at", "has_double_slash_redirect",
    "num_query_params", "has_punycode", "suspicious_tld", "brand_mismatch",
]

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:")
_PORT_RE = re.compile(r"^[^/:@]+:\d+(/|$|\?|#)")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)*$")


def _ascii_host(host):
    """Convert an international host name as current browsers do. Raises UnicodeError if it is not valid.

    Python's own "idna" codec follows an older standard that turns \u00df into ss and drops invisible joiners, so a
    look-alike such as americanexpre\u00df.com would be analysed as the real site.
    """
    if host.isascii():
        return host.encode("idna").decode("ascii")
    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        if any(c in host for c in "\u00df\u03c2\u200c\u200d"):
            raise
        old = host.encode("idna").decode("ascii")  # for example emoji names, which the newer standard refuses
        if "xn--" not in old:
            raise
        return old


def normalize_url(raw):
    """Return (normalized_url, error). Only http/https URLs are accepted."""
    if raw is None or not str(raw).strip():
        return None, "Please enter a URL."
    url = str(raw).strip()
    if len(url) > 2048:
        return None, "URL is too long (maximum 2048 characters)."
    if any(c.isspace() or ord(c) < 32 for c in url):
        return None, "URL must not contain spaces or control characters."
    if "://" in url:
        if url.split("://", 1)[0].lower() not in ("http", "https"):
            return None, "Only http:// and https:// URLs can be analysed."
    elif _SCHEME_RE.match(url) and not _PORT_RE.match(url):
        return None, "Only http:// and https:// URLs can be analysed."
    else:
        url = "http://" + url  # scheme missing: assume http (stated in the report)
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None, "That does not look like a valid URL."
    if not host:
        return None, "URL has no host name."
    host = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 6:
            return None, "IPv6 addresses are not supported."
        host_ascii = host
    except ValueError:
        try:
            host_ascii = _ascii_host(host)
        except UnicodeError:
            return None, "Host name contains invalid characters."
        if "." not in host_ascii or not _HOST_RE.match(host_ascii) or len(host_ascii) > 253:
            return None, "URL must contain a valid domain name (e.g. example.com)."
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = (userinfo + "@" if userinfo else "") + host_ascii + (f":{port}" if port else "")
    normalized = urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, ""))
    if len(normalized) > 2048:  # adding http:// or encoding the host can push it over the limit
        return None, "URL is too long (maximum 2048 characters)."
    return normalized, None


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# Use the bundled public suffix list.
# Do not download or contact external servers during extraction.
_domain_extractor = tldextract.TLDExtract(
    suffix_list_urls=(),
    extra_suffixes=("bank.in",),  # each Indian bank has its own name under .bank.in
    include_psl_private_domains=True
)


def registered_domain(host):
    """Return the registrable domain using the public suffix list."""
    if not host:
        return ""

    host = host.lower().rstrip(".")

    if is_ip(host):
        return host

    result = _domain_extractor(host)

    if result.top_domain_under_public_suffix:
        return result.top_domain_under_public_suffix

    return host


def _entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def extract_features(url):
    """Return an ordered dict-like of numeric features for a (normalised) URL."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path, query = parts.path or "", parts.query or ""
    ip = is_ip(host)
    rd = registered_domain(host)
    rd_label = rd.split(".")[0] if rd else ""
    tld = host.rsplit(".", 1)[-1] if "." in host and not ip else ""
    tokens = set(re.split(r"[^a-z0-9]+", host))
    lowered = url.lower()
    after_scheme = url.split("://", 1)[-1]

    f = {
        "url_length": len(url),
        "domain_length": len(host),
        "path_length": len(path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_special_chars": sum(1 for c in url if not c.isalnum() and c not in ".-/:"),
        "num_digits": sum(c.isdigit() for c in url),
        "digit_ratio_domain": (sum(c.isdigit() for c in host) / len(host)) if host else 0.0,
        "domain_entropy": _entropy(host),
        "has_ip": int(ip),
        "uses_https": int(parts.scheme == "https"),
        "suspicious_keyword_count": sum(1 for k in SUSPICIOUS_KEYWORDS if k in lowered),
        "is_shortener": int(host in SHORTENERS or rd in SHORTENERS),
        "num_subdomains": 0 if ip else max(0, len(host.split(".")) - len(rd.split("."))),
        "has_at": int("@" in parts.netloc),
        "has_double_slash_redirect": int("//" in after_scheme.split("/", 1)[-1]) if "/" in after_scheme else 0,
        "num_query_params": len([p for p in query.split("&") if p]),
        "has_punycode": int("xn--" in host),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "brand_mismatch": int(any(b in tokens and b != rd_label for b in BRANDS)),
    }
    return {k: f[k] for k in FEATURE_NAMES}


def feature_vector(url):
    f = extract_features(url)
    return [f[k] for k in FEATURE_NAMES]
