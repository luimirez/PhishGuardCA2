from detection.url_analyzer import analyze_url

def test_safe_example_url():
    result = analyze_url("https://example.com")

    assert result["valid"] is True
    assert result["score"] == 0
    assert result["risk_level"] == "Low"

def test_suspicious_ip_url():
    result = analyze_url(
        "http://192.0.2.10/verify-account"
    )

    assert result["valid"] is True
    assert result["score"] >= 30
    assert result["risk_level"] == "Medium"

def test_invalid_scheme():
    result = analyze_url("ftp://example.com")

    assert result["valid"] is False