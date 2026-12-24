"""Optional threat-intelligence providers. Keys come from environment variables only.

A provider receives the URL text and asks a *third-party reputation service* about it.
The investigated site itself is never contacted.
"""
import base64
from datetime import datetime, timezone

import requests


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class VirusTotalProvider:
    name = "VirusTotal (v3 API)"

    def __init__(self, api_key):
        self.api_key = api_key

    def lookup(self, url):
        base = {"provider": self.name, "retrieved_at": _now()}
        if not self.api_key:
            return {**base, "status": "not_configured", "note": "Set VT_API_KEY in .env to enable."}
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                             headers={"x-apikey": self.api_key}, timeout=8, allow_redirects=False)
        except requests.RequestException as exc:
            return {**base, "status": "unavailable", "note": f"Service unreachable ({exc.__class__.__name__})."}
        if r.status_code == 404:
            return {**base, "status": "not_found", "note": "URL has not been scanned by this provider."}
        if r.status_code != 200:
            return {**base, "status": "error", "note": f"Provider returned HTTP {r.status_code}."}
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {**base, "status": "ok", "stats": stats}


def get_provider_results(url, config):
    """Run every configured provider; failures never break the investigation."""
    results = []
    for provider in (VirusTotalProvider(config.get("VT_API_KEY", "")),):
        try:
            results.append(provider.lookup(url))
        except Exception as exc:  # noqa: BLE001 - external code must never crash the app
            results.append({"provider": provider.name, "status": "error", "retrieved_at": _now(),
                            "note": f"Unexpected error ({exc.__class__.__name__})."})
    return results
