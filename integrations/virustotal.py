
import os
import base64

import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = 15


class VirusTotalError(Exception):
    """Raised when a VirusTotal API request fails."""
    pass


def get_headers():
    """Prepare authentication headers."""

    if not API_KEY:
        raise VirusTotalError("VirusTotal API key is missing.")

    return {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }


def validate_url(url):
    """Basic URL validation."""

    if not isinstance(url, str):
        raise ValueError("URL must be text.")

    if not url.startswith(("http://", "https://")):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")


def encode_url(url):
    """Encode a URL for VirusTotal lookup."""

    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8")

    return encoded.rstrip("=")


def get_url_report(url):
    """Retrieve an existing VirusTotal URL report."""

    validate_url(url)

    try:
        response = requests.get(
            f"{BASE_URL}/urls/{encode_url(url)}",
            headers=get_headers(),
            timeout=TIMEOUT
        )

        if response.status_code == 404:
            return None

        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        raise VirusTotalError(
            f"Unable to retrieve URL report: {error}"
        ) from error


def submit_url(url):
    """Submit a URL to VirusTotal for analysis."""

    validate_url(url)

    try:
        response = requests.post(
            f"{BASE_URL}/urls",
            headers=get_headers(),
            data={"url": url},
            timeout=TIMEOUT
        )

        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        raise VirusTotalError(
            f"Unable to submit URL: {error}"
        ) from error


def get_analysis(analysis_id):
    """Retrieve a submitted analysis."""

    if not analysis_id:
        raise ValueError("Analysis ID is required.")

    try:
        response = requests.get(
            f"{BASE_URL}/analyses/{analysis_id}",
            headers=get_headers(),
            timeout=TIMEOUT
        )

        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        raise VirusTotalError(
            f"Unable to retrieve analysis: {error}"
        ) from error


def check_url(url):
    """
    Check an existing URL report.
    If no report exists, submit the URL for analysis.

    Does not repeatedly poll pending analyses.
    """

    try:
        report = get_url_report(url)

        if report is not None:
            return {
                "status": "completed",
                "source": "existing_report",
                "data": report.get("data", {})
            }

        submission = submit_url(url)

        return {
            "status": "pending",
            "source": "new_submission",
            "analysis_id": submission.get("data", {}).get("id"),
            "message": "URL submitted. Analysis is not yet complete."
        }

    except (VirusTotalError, ValueError) as error:
        return {
            "status": "unavailable",
            "message": str(error)
        }
