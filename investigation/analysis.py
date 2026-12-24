"""Explainable analysis: indicators + heuristic score + ML probability -> overall risk."""
import json

from database.db import db
from database.models import Investigation, ThreatIndicator
from intelligence.domain_analysis import get_domain_info
from intelligence.official_sites import official_site
from intelligence.providers import get_provider_results
from ml.feature_extraction import extract_features
from ml.predict import predict_url

ML_WEIGHT = 0.5  # overall = 0.5 * ML probability(0-100) + 0.5 * heuristic(0-100)

RECOMMENDATIONS = {
    "Low": ["Treat this as 'no strong warning signs found', not as a guarantee of safety.",
            "Still avoid entering passwords or payment details unless you reached the site yourself via a trusted bookmark."],
    "Medium": ["Do not enter credentials or payment details on this page.",
               "Check the sender/source of the link and confirm through an official channel.",
               "Type the official website address manually instead of clicking the link."],
    "High": ["Do not open this link or enter any information.",
             "Report it to your IT/security team or the impersonated organisation.",
             "If you already clicked and entered a password, change it immediately and enable multi-factor authentication."],
    "Critical": ["Do NOT open this link. Delete the message that contained it.",
                 "Report it to your IT/security team and the impersonated organisation.",
                 "If you interacted with it, change affected passwords now, enable MFA and monitor your accounts."],
}


def risk_level(score):
    return "Low" if score < 30 else "Medium" if score < 60 else "High" if score < 80 else "Critical"


def _ind(name, category, severity, description):
    return {"name": name, "category": category, "severity": severity, "description": description}


def build_indicators(f, official=None):
    s, ok = [], []

    def add(cond, bad, good):
        (s if cond else ok).append(bad if cond else good)

    if official:
        ok.append(_ind("Official website", "safe", 0, f"The address belongs to {official}. It is on this app's list of official websites."))
    add(f["has_ip"], _ind("IP address as host", "suspicious", 25, "The URL uses a raw IP address instead of a domain name."),
        _ind("Domain name used", "safe", 0, "The host is a domain name, not a raw IP address."))
    add(f["has_at"], _ind("'@' in URL", "suspicious", 20, "Text before '@' is ignored by browsers and is used to disguise the real destination."),
        _ind("No '@' trick", "safe", 0, "No '@' symbol hides the real host."))
    add(f["brand_mismatch"] and not official, _ind("Brand name in unrelated domain", "suspicious", 20, "A well-known brand name appears in the host, but the registered domain belongs to someone else."),
        _ind("No brand impersonation pattern", "safe", 0, "No known brand name is embedded in an unrelated domain."))
    add(f["is_shortener"], _ind("URL shortener", "suspicious", 15, "Shorteners hide the final destination."),
        _ind("Not a known shortener", "safe", 0, "The host is not a known URL-shortening service."))
    add(f["has_punycode"], _ind("Punycode (xn--)", "suspicious", 15, "Internationalised domains can imitate look-alike characters."),
        _ind("No punycode", "safe", 0, "No internationalised look-alike encoding found."))
    k = f["suspicious_keyword_count"]
    add(k > 0, _ind("Suspicious keywords", "suspicious", min(8 * k, 24), f"{k} phishing-style keyword(s) found (e.g. login, verify, secure)."),
        _ind("No suspicious keywords", "safe", 0, "No common phishing keywords found."))
    add(f["suspicious_tld"], _ind("Frequently abused TLD", "suspicious", 12, "The top-level domain is often used for throw-away or malicious sites."),
        _ind("Common TLD", "safe", 0, "The top-level domain is not on the frequently-abused list."))
    add(f["num_subdomains"] >= 3, _ind("Many subdomains", "suspicious", 12, f"{f['num_subdomains']} subdomain levels can hide the real domain."),
        _ind("Normal subdomain depth", "safe", 0, "Few or no subdomains."))
    add(not f["uses_https"], _ind("No HTTPS", "suspicious", 10, "Traffic is not encrypted. (HTTPS alone never proves a site is legitimate.)"),
        _ind("Uses HTTPS", "safe", 0, "Encrypted connection. Note: many phishing sites also use HTTPS."))
    hy = f["num_hyphens"]
    add(hy >= 3, _ind("Many hyphens", "suspicious", 8, f"{hy} hyphens in the URL; common in look-alike domains."),
        _ind("Few hyphens", "safe", 0, "No unusual number of hyphens."))
    L = f["url_length"]
    add(L > 75, _ind("Long URL", "suspicious", 12 if L > 100 else 6, f"URL is {L} characters long."),
        _ind("Reasonable length", "safe", 0, f"URL is {L} characters long."))
    add(f["has_double_slash_redirect"], _ind("Embedded '//' in path", "suspicious", 8, "May indicate a redirect to another site."),
        _ind("No embedded redirect pattern", "safe", 0, "No '//' redirect pattern in the path."))
    add(f["digit_ratio_domain"] > 0.3 and not f["has_ip"], _ind("Digit-heavy domain", "suspicious", 6, "Many digits in the domain, typical of auto-generated names."),
        _ind("Normal digit use", "safe", 0, "The domain is not digit-heavy."))
    return s, ok


def run_investigation(url, model_path, config=None):
    config = config or {}
    f = extract_features(url)
    official = official_site(url)
    suspicious, safe = build_indicators(f, official)
    heuristic = min(100, sum(i["severity"] for i in suspicious))
    ml = predict_url(url, model_path)
    if official:
        # Real and fake sign-in pages use the same words, so the model's estimate says nothing about a confirmed owner.
        overall = round((1 - ML_WEIGHT) * heuristic)
        if ml:
            ml = {**ml, "label": "official"}
    elif ml:
        overall = round(ML_WEIGHT * ml["phishing_probability"] * 100 + (1 - ML_WEIGHT) * heuristic)
    else:
        overall = heuristic
    overall = max(0, min(100, overall))
    level = risk_level(overall)

    top = sorted(suspicious, key=lambda i: -i["severity"])[:3]
    parts = [f"Overall risk score {overall}/100 ({level})."]
    if official:
        parts.append(f"This is an official website address: it belongs to {official}.")
        if ml:
            parts.append(f"The ML model ({ml['model_name']}) alone estimated {ml['phishing_probability']*100:.1f}%, but this was not "
                         "counted, because it reads only wording and real sign-in pages use the same words as fake ones.")
        parts.append(f"Rule-based indicators contribute {heuristic}/100 at half weight.")
    elif ml:
        parts.append(f"The ML model ({ml['model_name']}) estimates a {ml['phishing_probability']*100:.1f}% probability of phishing "
                     "(a model output, not a certainty).")
        parts.append(f"Rule-based indicators contribute {heuristic}/100; the overall score is {int(ML_WEIGHT*100)}% ML probability + "
                     f"{int((1-ML_WEIGHT)*100)}% heuristic score.")
    else:
        parts.append("No trained model was found, so the score uses rule-based indicators only.")
    parts.append("Main reasons: " + "; ".join(i["name"] for i in top) + "." if top else "No suspicious indicators were triggered.")
    parts.append("A low score does not guarantee the URL is safe.")
    advice = RECOMMENDATIONS[level]
    if official and level == "Low":
        advice = ["Before signing in, check that your browser's address bar shows exactly this address.",
                  "Never share a password, PIN or one-time code because a message or caller asked for it, even on a real website."]

    intel = {"domain": get_domain_info(url, config.get("ENABLE_DNS_LOOKUP", False)),
             "providers": get_provider_results(url, config)}
    intel["domain"]["official_site"] = official
    return {
        "ml": ml, "features": f, "indicators": suspicious + safe, "heuristic_score": heuristic,
        "risk_score": overall, "risk_level": level, "explanation": " ".join(parts),
        "recommendations": advice, "intel": intel,
    }


def save_investigation(user, original_url, normalized_url, result):
    ml = result["ml"]
    inv = Investigation(
        user_id=user.id, original_url=original_url[:2048], normalized_url=normalized_url,
        domain=result["intel"]["domain"]["host"][:255],
        ml_label=ml["label"] if ml else "unavailable",
        ml_probability=ml["phishing_probability"] if ml else None,
        heuristic_score=result["heuristic_score"], risk_score=result["risk_score"],
        risk_level=result["risk_level"], explanation=result["explanation"],
        features_json=json.dumps(result["features"]), intel_json=json.dumps(result["intel"]),
        recommendations_json=json.dumps(result["recommendations"]),
    )
    for i in result["indicators"]:
        inv.indicators.append(ThreatIndicator(**i))
    db.session.add(inv)
    db.session.commit()
    return inv
