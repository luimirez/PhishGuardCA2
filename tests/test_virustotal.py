import requests
import pytest

from integrations import virustotal

class FakeResponse:
    """Simulates a VirusTotal HTTP response."""

    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self.data = data or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(
                f"HTTP error: {self.status_code}"
            )

    def json(self):
        return self.data

@pytest.fixture
def api_key(monkeypatch):
    """Provide a dummy API key for tests."""

    monkeypatch.setattr(
        virustotal,
        "API_KEY",
        "test-api-key"
    )

def test_get_existing_url_report(monkeypatch, api_key):
    """Test retrieval of an existing URL report."""

    report = {
        "data": {
            "id": "test-url-id",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "harmless": 60
                }
            }
        }
    }

    def mock_get(*args, **kwargs):
        return FakeResponse(200, report)

    monkeypatch.setattr(
        virustotal.requests,
        "get",
        mock_get
    )

    result = virustotal.get_url_report(
        "https://example.com"
    )

    assert result == report
    assert result["data"]["id"] == "test-url-id"

def test_submit_url_when_report_missing(monkeypatch, api_key):
    """Test URL submission when no existing report is found."""

    def mock_get(*args, **kwargs):
        return FakeResponse(404)

    def mock_post(*args, **kwargs):
        return FakeResponse(
            200,
            {
                "data": {
                    "id": "analysis-123",
                    "type": "analysis"
                }
            }
        )

    monkeypatch.setattr(
        virustotal.requests,
        "get",
        mock_get
    )

    monkeypatch.setattr(
        virustotal.requests,
        "post",
        mock_post
    )

    result = virustotal.check_url(
        "https://new-example.com"
    )

    assert result["status"] == "pending"
    assert result["source"] == "new_submission"
    assert result["analysis_id"] == "analysis-123"

def test_existing_report_does_not_submit_again(monkeypatch, api_key):
    """Test that an existing report is reused."""

    report = {
        "data": {
            "id": "existing-id",
            "attributes": {}
        }
    }

    def mock_get(*args, **kwargs):
        return FakeResponse(200, report)

    def mock_post(*args, **kwargs):
        pytest.fail("URL should not be submitted again")

    monkeypatch.setattr(
        virustotal.requests,
        "get",
        mock_get
    )

    monkeypatch.setattr(
        virustotal.requests,
        "post",
        mock_post
    )

    result = virustotal.check_url(
        "https://example.com"
    )

    assert result["status"] == "completed"
    assert result["source"] == "existing_report"

def test_rate_limit_returns_unavailable(monkeypatch, api_key):
    """Test handling of VirusTotal HTTP 429 responses."""

    def mock_get(*args, **kwargs):
        return FakeResponse(429)

    monkeypatch.setattr(
        virustotal.requests,
        "get",
        mock_get
    )

    result = virustotal.check_url(
        "https://example.com"
    )

    assert result["status"] == "unavailable"
    assert "429" in result["message"]

def test_invalid_url_is_rejected():
    """Test that unsupported URL schemes are rejected."""

    with pytest.raises(ValueError):
        virustotal.get_url_report(
            "ftp://example.com"
        )


def test_missing_api_key_returns_unavailable(monkeypatch):
    """Test handling of a missing API key."""

    monkeypatch.setattr(
        virustotal,
        "API_KEY",
        None
    )

    result = virustotal.check_url(
        "https://example.com"
    )

    assert result["status"] == "unavailable"
    assert "API key is missing" in result["message"]


def test_analysis_retrieval(monkeypatch, api_key):
    """Test retrieval of a completed analysis."""

    analysis = {
        "data": {
            "id": "analysis-123",
            "attributes": {
                "status": "completed"
            }
        }
    }

    def mock_get(*args, **kwargs):
        return FakeResponse(200, analysis)

    monkeypatch.setattr(
        virustotal.requests,
        "get",
        mock_get
    )

    result = virustotal.get_analysis("analysis-123")

    assert result == analysis
    assert result["data"]["attributes"]["status"] == "completed"