"""Features for the second model. Nothing here ever connects to a URL: only its text is used.

The first model learned that anything except a plain https://www. home page is phishing, because that was
true in its data. To stop that shortcut, the scheme, a leading 'www.' and a bare trailing '/' are ignored.
"""
import re
from functools import lru_cache
from urllib.parse import urlsplit

import numpy as np
import tldextract
from sklearn.feature_extraction.text import HashingVectorizer

from .feature_extraction import BRANDS, SHORTENERS, SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS, _entropy, is_ip

LINK_FEATURES = [
    "host_length", "host_entropy", "host_digits", "host_digit_ratio", "host_hyphens", "num_subdomains", "longest_label",
    "name_length", "vowel_ratio", "has_ip", "has_punycode", "is_shortener", "suspicious_tld", "tld_length", "free_hosting",
    "has_port", "has_at", "brand_in_host", "brand_in_path", "keywords_in_host", "keywords_in_path",
    "path_length", "path_depth", "path_digits", "path_entropy", "path_hyphens", "longest_path_part", "path_special_chars",
    "percent_codes", "script_extension", "html_extension", "wordpress_folder", "hidden_folder", "double_slash", "long_hex",
    "num_query_params", "query_length",
]
TEXT_LENGTH = 200

# Bundled public suffix list only; no download. The difference between the two shows free hosting such as web.app.
_public = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=False)
_private = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
_HEX = re.compile(r"[0-9a-f]{16,}")
_EXT = re.compile(r"\.(php|html?|aspx?|jsp|cgi)$")


def canonical(url):
    """Return (host without www, path without a bare '/', query, netloc)."""
    p = urlsplit(url)
    host = (p.hostname or "").lower().rstrip(".")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    return host, "" if p.path == "/" else p.path, p.query, p.netloc


def link_text(url):
    host, path, query, _ = canonical(url)
    return f"{host}{path}?{query}"


def link_shape(url):
    _host, path, query, _ = canonical(url)
    return "query" if query else "path" if path else "home"


def link_vector(url):
    host, path, query, netloc = canonical(url)
    ip = is_ip(host)
    pub, prv = _public(host), _private(host)
    name = prv.domain or host
    sub = [] if ip else [s for s in prv.subdomain.split(".") if s]
    tld = "" if ip else pub.suffix.rsplit(".", 1)[-1]
    tokens = set(re.split(r"[^a-z0-9]+", host))
    low = path.lower()
    rest = low + "?" + query.lower()
    parts = [x for x in low.split("/") if x]
    ext = _EXT.search(low)
    letters = [c for c in name if c.isalpha()]
    digits = sum(c.isdigit() for c in host)
    return [
        len(host), _entropy(host), digits, digits / len(host) if host else 0, host.count("-"), len(sub),
        max((len(x) for x in host.split(".")), default=0), len(name),
        sum(c in "aeiou" for c in letters) / len(letters) if letters else 0,
        int(ip), int("xn--" in host), int(host in SHORTENERS or prv.top_domain_under_public_suffix in SHORTENERS),
        int(tld in SUSPICIOUS_TLDS), len(tld), int(pub.suffix != prv.suffix),
        int(bool(re.search(r":\d+$", netloc))), int("@" in netloc),
        int(any(b in tokens and b != name for b in BRANDS)),
        int(any(b in rest and b != name for b in BRANDS)),
        sum(k in host for k in SUSPICIOUS_KEYWORDS), sum(k in rest for k in SUSPICIOUS_KEYWORDS),
        len(path), len(parts), sum(c.isdigit() for c in path), _entropy(low), path.count("-"),
        max((len(x) for x in parts), default=0), sum(1 for c in path if not c.isalnum() and c not in "/.-_%"),
        rest.count("%"), int(bool(ext) and ext.group(1) == "php"), int(bool(ext) and ext.group(1).startswith("htm")),
        int(bool(re.search(r"/wp-(content|includes|admin)", low))), int("/." in low), int("//" in path),
        int(bool(_HEX.search(rest))), len([x for x in query.split("&") if x]), len(query),
    ]


@lru_cache(maxsize=2)
def vectorizer(low, high, bits):
    """Counts short letter groups. It has no vocabulary, so nothing needs to be stored in the model file."""
    return HashingVectorizer(analyzer="char", ngram_range=(low, high), n_features=2 ** bits, alternate_sign=False,
                             norm="l2", dtype=np.float32)


def phishing_probability(bundle, urls):
    """Average of the two small models: one reads the features, one reads short letter groups."""
    X = np.array([link_vector(u) for u in urls], dtype=np.float32)
    text = vectorizer(*bundle["ngrams"]).transform([link_text(u)[:TEXT_LENGTH] for u in urls])
    return (bundle["model"].predict_proba(X)[:, 1] + bundle["text_model"].predict_proba(text)[:, 1]) / 2
