import re

from detection.risk_scoring import calculate_risk
from detection.url_analyzer import analyze_url

EMAIL_RULES = [
    (
        "Urgency language",
        r"\b(urgent|immediately|action required|final warning|limited time)\b",
        10,
        "The message uses language designed to create urgency."
    ),
    (
        "Credential request",
        r"\b(password|passode|credentials|verify your account|confirm your identity|login details)\b",
        20,
        "The message contains requests or references to account credentials."
    ),
    (
        "Fianacial request",
        r"\b(bank details|payment details|wire transfer|gift card|bitcoin|cryptocurrency)\b",
        15,
        "The message contains potentially suspicious financial requests."
    ),
    (
        "Account threat",
        r"\b(account (?:will be|has been|is) (?:suspended|locked|closed)|access will be restricted|unusual activity detected)\b",
        15,
        "The message threatens account suspension or restricted access."
    )
]

def analyze_email(raw_email):

    if not isinstance(raw_email, str) or not raw_email.strip():
        return {
            "valid": False,
            "error": "Please enter email content."
        }

    email_content = raw_email.strip()

    if len(email_content) > 20000:
        return {
            "valid": False,
            "error": "Email content exceeds the 20,000 character limit."
        }

    indicators = []

    def add_indicator(name, points, description):
        indicators.append({
            "name": name,
            "points": points,
            "description": description
        })

    #Analyse email text using predifined rules
    for name, pattern, points, description in EMAIL_RULES:

        if re.search(pattern, email_content, re.IGNORECASE):
            add_indicator(name, points, description)

    #Extract URLs contained in the email
    extracted_urls = re.findall(
        r"https?://[^\s<>\"']+",
        email_content,
        re.IGNORECASE
    )

    link_results = []

    for raw_link in extracted_urls[:10]:

        link = raw_link.rstrip(".,;:!?)]}")

        url_result = analyze_url(link)

        if url_result["valid"]:
            link_results.append({
                "url": link,
                "score": url_result["score"],
                "risk_level": url_result["risk_level"]
            })

    # Include findingd from the URL detection engine
    if any(link["score"] >= 30 for link in link_results):

        add_indicator(
            "Suspicious URL detected",
            20,
            "The email contains a url with multiple suspicious characteristics."
        )

    elif any(link["score"] > 0 for link in link_results):

        add_indicator(
            "URL charateristics detected",
            10,
            "At least one email URL has unusual characteristics."
        )

    score, risk_level = calculate_risk(indicators)

    return {
        "valid": True,
        "score": score,
        "risk_level": risk_level,
        "indicators": indicators,
        "links": link_results
    }