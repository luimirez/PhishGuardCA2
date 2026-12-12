
from detection.email_analyzer import analyze_email


def test_normal_email():

    result = analyze_email(
        "Hello, our meeting is scheduled for Monday at 10 AM."
    )

    assert result["valid"] is True
    assert result["score"] == 0
    assert result["risk_level"] == "Low"


def test_suspicious_email():

    email = (
        "URGENT! Your account will be suspended. "
        "Verify your account and confirm your password immediately."
    )

    result = analyze_email(email)

    assert result["valid"] is True
    assert result["score"] >= 30
    assert result["risk_level"] == "Medium"


def test_email_with_suspicious_url():

    email = (
        "Please verify your account here: "
        "http://192.0.2.10/verify-account"
    )

    result = analyze_email(email)

    assert result["valid"] is True
    assert len(result["links"]) == 1
    assert result["risk_level"] == "Medium"


def test_empty_email():

    result = analyze_email("")

    assert result["valid"] is False
