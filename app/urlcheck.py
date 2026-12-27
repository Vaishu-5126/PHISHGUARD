"""Looks for warning signs in links. Links are only read as text, never opened."""
import ipaddress
import re
from urllib.parse import urlsplit

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "sbi": "sbi.co.in",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"}
BAIT = ("login", "verify", "secure", "update", "account", "password")


def is_official(host, brand, official):
    if brand == "amazon":
        return host in ("amazon.com", "amazon.in") or host.endswith((".amazon.com", ".amazon.in"))
    return host == official or host.endswith("." + official)


def check_url(url):
    full = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(full)
        host = (parts.hostname or "").lower()
    except ValueError:
        return {"url": url, "score": 50, "reasons": ["The link is badly formed"]}

    found = []  # (points, reason)
    try:
        ipaddress.ip_address(host)
        found.append((40, "Uses an IP address instead of a website name"))
    except ValueError:
        pass
    if "@" in parts.netloc:
        found.append((35, "Contains '@', which can hide the real destination"))
    if host.startswith("xn--") or ".xn--" in host:
        found.append((30, "Uses look-alike characters in the name"))

    words = re.split(r"[.\-]", host)
    plain = [w.replace("0", "o").replace("1", "l") for w in words]
    for brand, official in BRANDS.items():
        if brand in plain and not is_official(host, brand, official):
            found.append((45, f"Mentions '{brand}' but is not its official site"))
            break

    if host in SHORTENERS:
        found.append((20, "Shortened link hides the destination"))
    if parts.scheme == "http":
        found.append((10, "Does not use HTTPS"))
    if len(words) > 4:
        found.append((15, "Unusually many parts in the website name"))
    if any(word in full.lower() for word in BAIT):
        found.append((10, "Uses words that push you to sign in or verify"))

    return {"url": url, "score": min(sum(p for p, _ in found), 100), "reasons": [r for _, r in found]}


def check_text(text, limit=20):
    urls = list(dict.fromkeys(u.rstrip(".,;:!?") for u in URL_RE.findall(text)))[:limit]
    return [check_url(u) for u in urls]
