import ipaddress
from urllib.parse import urlsplit

from detection.risk_scoring import calculate_risk

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "goo.gl",
    "ow.ly",
    "rb.gy",
    "buff.ly"
}

SUSPICIOUS_WORDS = {
    "login",
    "secure",
    "verify",
    "account",
    "update",
    "password",
    "banking",
    "wallet",
    "confirm",
    "signin",
    "urgent",
    "suspend",
    "security",
}

def analyze_url(raw_url):

    if not isinstance(raw_url, str) or not raw_url.strip():
        return {
            "valid": False,
            "error": "Please enter a valid URL."
        }

    url = raw_url.strip()

    if len(url) > 2048 or any(char.isspace() for char in url):
        return {
            "valid": False,
            "error": "The URL is too long or contains whitespace."
        }

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Invalid URL scheme. Only HTTP and HTTPS are allowed.")

        if not parsed.netloc:
            raise ValueError("Invalid URL. Please provide a valid URL or domain.")

        hostname = parsed.hostname

        if not hostname or any(char.isspace() for char in hostname):
            raise ValueError("Invalid hostname in the URL.")

        port = parsed.port

    except ValueError as error:
        return {
            "valid": False,
            "error": str(error)
        }

    hostname = hostname.lower().rstrip(".")
    indicators = []

    def add_indicator(name, points, description):
        indicators.append({
            "name": name,
            "points": points,
            "description": description
        })

    # 1. Check HTTPS scheme
    if parsed.scheme.lower() == "http":
        add_indicator(
            "Unencrypted Connection",
            10,
            "The URL uses HTTP instead of HTTPS, which is less secure."
        )

    # 2. Check for IP address in hostname
    try:
        ipaddress.ip_address(hostname)
        add_indicator(
            "IP Address in URL",
            25,
            "The URL contains an IP address instead of a domain name."
        )

    except ValueError:
        pass  # Not an IP address, which is good

    # 3. check suspicious authentication words in the URL path
    if parsed.username is not None or parsed.password is not None:
        add_indicator(
            "Embedded credentials in URL",
            20,
            "The URL contains a username or password, which is unusual and potentially malicious."
        )

    # 4. Check internationalized domain encoding (IDN) homograph attacks
    if "xn--" in hostname:
        add_indicator(
            "IDN Homograph Attack",
            20,
            "The domain contains Punycode encoding, which can be used for homograph attacks."
        )

    #5. Check excessive subdomains
    if len(hostname.split(".")) > 4:
        add_indicator(
            "Excessive Subdomains",
            10,
            "The hostname contains a high number of labels."
        )

    # 6. Check for URL shorteners
    if any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in SHORTENERS
    ):
        add_indicator(
            "URL Shortener",
            15,
            "The URL uses a known URL shortening service, which can obscure the final destination."
        )

    # 7. Check for suspicious keywords in the URL path
    found_words = [
        word for word in sorted(SUSPICIOUS_WORDS) if word in parsed.path.lower()
    ]
    if found_words:
        add_indicator(
            "Suspicious Keywords in URL Path",
            10,
            f"The URL path contains suspicious keywords: {', '.join(found_words)}."
        )

    # 8. Check unusual port numbers
    if port is not None and port not in (80, 443):
        add_indicator(
            "Unusual Port Number",
            10,
            f"The URL uses an unusual port number: {port}."
        )

    # 9. Check for long URL length
    if len(url) >= 100:
        add_indicator(
            "Long URL Length",
            5,
            "The URL is unusually long, which can be a tactic to obfuscate malicious intent."
        )
    score, risk_level = calculate_risk(indicators)

    return {
        "valid": True,
        "url": url,
        "score": score,
        "risk_level": risk_level,
        "indicators": indicators
    }