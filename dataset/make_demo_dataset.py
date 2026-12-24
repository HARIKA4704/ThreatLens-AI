"""Generate a SMALL SYNTHETIC demo dataset (development/testing ONLY).

It is NOT real phishing data and results on it say nothing about real-world accuracy.
For real results use a documented dataset - see dataset/README.md.
"""
import csv
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent / "demo_urls_SYNTHETIC.csv"
LEGIT = ["wikipedia.org", "github.com", "python.org", "stackoverflow.com", "mozilla.org", "bbc.co.uk",
         "nytimes.com", "amazon.in", "flipkart.com", "irctc.co.in", "microsoft.com", "apple.com",
         "google.com", "paypal.com", "linkedin.com", "coursera.org", "nptel.ac.in", "ieee.org",
         "arxiv.org", "medium.com", "openai.com", "cloudflare.com", "dropbox.com", "netflix.com",
         "sbi.co.in", "hdfcbank.com", "icicibank.com", "paytm.com", "facebook.com", "instagram.com"]
WORDS = ["news", "docs", "blog", "help", "support", "pricing", "careers", "shop", "learn", "events",
         "contact", "team", "api", "download", "community", "research", "guide", "store", "videos"]
KW = ["login", "verify", "secure", "account", "update", "confirm", "banking", "password", "signin", "wallet"]
BR = ["paypal", "apple", "google", "microsoft", "amazon", "netflix", "sbi", "hdfc", "icici", "paytm", "dhl"]
TLD = ["xyz", "top", "tk", "ml", "click", "work", "support", "icu", "com", "net", "info", "online"]
SHORT = ["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "t.co", "is.gd"]


def rs(r, n=6):
    return "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def legit(r):
    d = r.choice(LEGIT)
    host = ("www." if r.random() < 0.5 else "") + d
    if r.random() < 0.15:
        host = r.choice(["accounts", "login", "support", "mail"]) + "." + d  # legit sites use these too
    path = r.choice(["", "/", f"/{r.choice(WORDS)}", f"/{r.choice(WORDS)}/{r.choice(WORDS)}-{r.randint(1,999)}",
                     f"/{r.choice(WORDS)}?q={rs(r,5)}&page={r.randint(1,9)}", "/login", "/account/settings"])
    return f"{'https' if r.random() < 0.88 else 'http'}://{host}{path}"


def phish(r):
    b, k, t = r.choice(BR), r.choice(KW), r.choice(TLD)
    p = r.randint(1, 8)
    if p == 1:
        return f"http://{b}-{k}-{rs(r,4)}.{t}/{k}/{rs(r)}.php"
    if p == 2:
        return f"http://{'.'.join(str(r.randint(1,254)) for _ in range(4))}/{k}/{b}/index.html"
    if p == 3:
        return f"http://{b}.com.{rs(r,7)}.{t}/{k}"
    if p == 4:
        return f"http://{r.choice(SHORT)}/{rs(r,7)}"
    if p == 5:
        return f"http://{r.choice(LEGIT)}@{rs(r,8)}.{t}/{k}"
    if p == 6:
        return f"{'https' if r.random()<.4 else 'http'}://{k}.{b}-{rs(r,5)}.{t}/{k}?id={rs(r)}&session={rs(r,10)}"
    if p == 7:  # harder: looks fairly plain
        return f"{'https' if r.random()<.6 else 'http'}://{rs(r,9)}.{r.choice(['com','net','online'])}/{r.choice(KW)}"
    return f"https://{b}{r.randint(1,99)}.{t}/{rs(r,5)}/{k}"


def main(n=1500, seed=42):
    r = random.Random(seed)
    rows, seen = [], set()
    for gen, label in ((legit, 0), (phish, 1)):
        count = 0
        while count < n:
            u = gen(r)
            if u not in seen:
                seen.add(u)
                rows.append((u, label))
                count += 1
    r.shuffle(rows)
    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])  # label: 1 = phishing, 0 = legitimate
        w.writerows(rows)
    print(f"Wrote {len(rows)} SYNTHETIC rows to {OUT}")


if __name__ == "__main__":
    main()
