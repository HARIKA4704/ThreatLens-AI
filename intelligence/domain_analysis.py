"""Local domain/IP facts. No connection is ever made to the investigated site."""
import ipaddress
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ml.feature_extraction import is_ip, registered_domain


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_domain_info(url, enable_dns=False):
    host = (urlsplit(url).hostname or "").lower()
    rd = registered_domain(host)
    info = {
        "host": host, "is_ip_address": is_ip(host), "registered_domain": rd,
        "tld": "" if is_ip(host) else host.rsplit(".", 1)[-1],
        "subdomain_part": "" if is_ip(host) or host == rd else host[: -(len(rd) + 1)],
        "source": "Local URL parsing (heuristic; no public-suffix list)", "retrieved_at": _now(),
        "whois": {"status": "not_configured",
                  "note": "WHOIS is not queried by default. Add a WHOIS provider in intelligence/providers.py to enable it."},
        "dns": {"status": "disabled", "note": "Set ENABLE_DNS_LOOKUP=1 to resolve the domain (DNS only, no HTTP connection)."},
    }
    if enable_dns and host:
        dns = {"source": "System DNS resolver", "retrieved_at": _now()}
        try:
            addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
            private = [a for a in addrs if not ipaddress.ip_address(a).is_global]
            dns.update(status="ok", addresses=addrs,
                       note=("Resolves to non-public address(es): " + ", ".join(private)) if private else "")
        except OSError as exc:
            dns.update(status="unresolved", note=f"Domain did not resolve ({exc.__class__.__name__}).")
        info["dns"] = dns
    return info
