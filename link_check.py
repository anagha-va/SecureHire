"""URL / link analysis. Only inspects the URL text, never opens it."""
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
              "rb.gy", "is.gd", "shorturl.at"}
BAD_TLDS = (".xyz", ".top", ".click", ".work", ".loan", ".tk", ".ml", ".gq", ".icu")
BRANDS = {"tcs": "tcs.com", "infosys": "infosys.com", "wipro": "wipro.com",
          "google": "google.com", "amazon": "amazon.com",
          "microsoft": "microsoft.com", "accenture": "accenture.com"}
KEYWORDS = ("login", "verify", "secure", "offer", "apply-now")


def check_link(url):
    """Return (link_score 0-100, list_of_flags), or (None, []) if no URL."""
    url = (url or "").strip()
    if not url:
        return None, []

    flags, score = [], 0
    has_scheme = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) is not None
    parsed = urlparse(url if has_scheme else "https://" + url)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]

    if host in SHORTENERS:
        score += 25
        flags.append("URL shortener hides the real destination")
    if has_scheme and parsed.scheme != "https":
        score += 15
        flags.append("Link does not use HTTPS")
    if host.endswith(BAD_TLDS):
        score += 20
        flags.append("Suspicious domain ending (." + host.rsplit(".", 1)[-1] + ")")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 25
        flags.append("IP address used instead of a domain name")
    if "@" in url:
        score += 15
        flags.append("URL contains an @ symbol")
    if host.count("-") >= 2:
        score += 10
        flags.append("Domain has many hyphens")
    if host.count(".") >= 3:
        score += 10
        flags.append("Too many subdomains")
    if any(k in host for k in KEYWORDS):
        score += 10
        flags.append("Domain contains words like login/verify/offer")
    if len(url) > 75:
        score += 5
        flags.append("Very long URL")

    for brand, official in BRANDS.items():
        if brand in host and host != official and not host.endswith("." + official):
            score += 30
            flags.append("Looks like " + brand.upper() + " but is not its official domain")
            break

    return min(score, 100), flags
