"""Recognises official bank, payment and sign-in addresses from the text of a link. Nothing is ever opened.

The model reads only wording, and a real sign-in page uses the same words as a fake one. Who owns the domain is what
tells them apart, and that cannot be learned from wording, so it is listed here.

Rules for adding an entry:
- DOMAINS: the organisation controls every page, and the public cannot publish there.
- SIGN_IN: sites where the public can publish (documents, posts, shops, payment requests). Only the exact host and path
  are listed. For example, anyone can create an invoice page on the real paypal.com.
- Check the owner first, for example with the organisation name in the site's certificate.
"""
import re
from urllib.parse import unquote, urlsplit

# Endings that only checked organisations can register.
PROTECTED = {
    "bank.in": "a bank regulated by the Reserve Bank of India",  # rbi.org.in, circular of 22 April 2025
    "bank": "a verified bank",  # register.bank/eligibility
    "gov": "a US government organisation",  # get.gov/domains/eligibility
}

DOMAINS = {
    # India
    "sbi.co.in": "State Bank of India", "onlinesbi.sbi": "State Bank of India", "hdfcbank.com": "HDFC Bank",
    "icicibank.com": "ICICI Bank", "axisbank.com": "Axis Bank", "kotak.com": "Kotak Mahindra Bank",
    "pnbindia.in": "Punjab National Bank", "bankofbaroda.in": "Bank of Baroda", "canarabank.com": "Canara Bank",
    "idfcfirstbank.com": "IDFC FIRST Bank", "yesbank.in": "YES BANK",
    "indusind.com": "IndusInd Bank", "federalbank.co.in": "Federal Bank",
    "rbi.org.in": "Reserve Bank of India", "npci.org.in": "National Payments Corporation of India",
    "phonepe.com": "PhonePe", "irctc.co.in": "IRCTC",
    "incometax.gov.in": "Income Tax Department, India", "uidai.gov.in": "UIDAI (Aadhaar)",
    "epfindia.gov.in": "Employees' Provident Fund Organisation", "digilocker.gov.in": "DigiLocker", "gst.gov.in": "GST, India",
    # International
    "netflix.com": "Netflix", "chase.com": "Chase",
    "bankofamerica.com": "Bank of America", "wellsfargo.com": "Wells Fargo", "citi.com": "Citi",
    "americanexpress.com": "American Express", "capitalone.com": "Capital One", "usbank.com": "U.S. Bank",
    "hsbc.co.uk": "HSBC", "barclays.co.uk": "Barclays", "lloydsbank.com": "Lloyds Bank", "lloydsbank.co.uk": "Lloyds Bank",
    "natwest.com": "NatWest", "santander.co.uk": "Santander",
    "usps.com": "United States Postal Service", "fedex.com": "FedEx", "dhl.com": "DHL",
}

# (host, allowed path starts). "" allows every path on that host; "/" alone means the home page only.
SIGN_IN = {
    "accounts.google.com": ("Google", ("",)), "myaccount.google.com": ("Google", ("",)),
    "login.microsoftonline.com": ("Microsoft", ("",)), "login.live.com": ("Microsoft", ("",)),
    "account.microsoft.com": ("Microsoft", ("",)), "account.live.com": ("Microsoft", ("",)),
    "paypal.com": ("PayPal", ("/", "/signin", "/login", "/home", "/in/home", "/us/home", "/in/signin", "/us/signin", "/myaccount")),
    "apple.com": ("Apple", ("",)), "appleid.apple.com": ("Apple", ("",)), "account.apple.com": ("Apple", ("",)),
    "idmsa.apple.com": ("Apple", ("",)), "support.apple.com": ("Apple", ("",)), "icloud.com": ("Apple", ("/",)),
    "paytm.com": ("Paytm", ("/", "/login")), "flipkart.com": ("Flipkart", ("/", "/account/login")),
    "coinbase.com": ("Coinbase", ("/", "/signin", "/login")), "login.coinbase.com": ("Coinbase", ("",)),
    "amazon.com": ("Amazon", ("/", "/ap/signin")), "amazon.in": ("Amazon", ("/", "/ap/signin")),
    "amazon.co.uk": ("Amazon", ("/", "/ap/signin")),
    "facebook.com": ("Facebook", ("/", "/login")), "m.facebook.com": ("Facebook", ("/", "/login")),
    "instagram.com": ("Instagram", ("/", "/accounts/login")), "web.whatsapp.com": ("WhatsApp", ("/",)),
    "linkedin.com": ("LinkedIn", ("/", "/login", "/uas/login")), "x.com": ("X", ("/", "/login", "/i/flow/login")),
    "github.com": ("GitHub", ("/", "/login")), "dropbox.com": ("Dropbox", ("/", "/login")),
    "login.yahoo.com": ("Yahoo", ("",)), "account.proton.me": ("Proton", ("",)), "discord.com": ("Discord", ("/", "/login")),
    "accounts.spotify.com": ("Spotify", ("",)), "id.atlassian.com": ("Atlassian", ("",)),
    "accounts.zoho.in": ("Zoho", ("",)), "accounts.zoho.com": ("Zoho", ("",)), "signin.ebay.com": ("eBay", ("",)),
    "razorpay.com": ("Razorpay", ("/",)), "dashboard.razorpay.com": ("Razorpay", ("",)),
    "dashboard.stripe.com": ("Stripe", ("",)), "accounts.binance.com": ("Binance", ("",)),
    "wordpress.com": ("WordPress.com", ("/", "/log-in")),
    "threatlens-ai-ylmd.onrender.com": ("ThreatLens AI", ("",)),
}

# Private pages that a real sign-in address often forwards to, as in ?continue=https://mail.google.com/mail/
LANDING = {"mail.google.com", "office.com", "outlook.office.com", "outlook.office365.com", "outlook.live.com"}

_ADDRESS = re.compile(r"(?:https?:|[/\\])[/\\]+([^/\\?#&\s\"'<>]+)")
_HOST = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*|\d+(?:\.\d+){3}")
_FILE = re.compile(r"[a-z0-9_-]+\.(?:html?|php|aspx?|jsp|do|go|srf|page|pdf|js|css|png|jpg|svg|ico|xml|txt)")


def _owner(host):
    """The organisation that controls every page on this host, or None."""
    labels = host.split(".")
    for i in range(len(labels)):
        ending = ".".join(labels[i:])
        if ending in DOMAINS:
            return DOMAINS[ending]
        if ending in PROTECTED and i > 0:
            return PROTECTED[ending]
    name, paths = SIGN_IN.get(host, (None, ()))
    return name if "" in paths else None


def _without_www(host):
    return host[4:] if host.startswith("www.") else host


def _leads_elsewhere(path, query):
    """True when the link carries another address that is not official, as in ?continue=https://other.site"""
    text = f"{path}?{query}"
    for _ in range(4):  # addresses are often encoded more than once
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    else:
        return True
    text = text.lower()
    if "ahr0c" in text:  # "http" in base64
        return True
    hosts = [m.rsplit("@", 1)[-1].split(":")[0] for m in _ADDRESS.findall(text)]
    # An address without https://, as in ?url=other.site/page. A normal file name such as login.html is fine.
    hosts += [t for t in re.split(r"[/\\?&=;,#:\s]+", text) if _HOST.fullmatch(t) and not _FILE.fullmatch(t)]
    return any(_without_www(h) not in LANDING and not _owner(_without_www(h)) for h in hosts)


def official_site(url):
    """Return the organisation's name if the address is a known official one, else None. Any doubt means None."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not re.fullmatch(r"[A-Za-z0-9.-]+", p.netloc):
        return None  # user names, ports, backslashes and other tricks
    host = _without_www(p.netloc.lower().rstrip("."))
    owner, path = _owner(host), p.path or "/"
    if not owner and host in SIGN_IN and ".." not in unquote(path):
        name, starts = SIGN_IN[host]
        owner = name if any(path in (start, start + "/") or (start != "/" and path.startswith(start + "/")) for start in starts) else None
    return None if not owner or _leads_elsewhere(path, p.query) else owner
