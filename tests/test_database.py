import sqlite3
import json

#------------------------------------------
#Old db Migration
#------------------------------------------
def test_old_database_migration(tmp_path):

    database_file = tmp_path / "old_database.db"

    connection = sqlite3.connect(database_file)

    connection.execute("""
        CREATE TABLE scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            indicators_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        INSERT INTO scans (
            url, score, risk_level, indicators_json
        )
        VALUES (?, ?, ?, ?)
    """, (
        "https://example.com",
        0,
        "Low",
        json.dumps([])
    ))

    connection.commit()
    connection.close()

    init_db(database_file)

    scans = get_recent_scans(db_path=database_file)

    assert len(scans) == 1
    assert scans[0]["target"] == "https://example.com"
    assert scans[0]["scan_type"] == "URL"
#------------------------------------------
#Current coding
#------------------------------------------
from database.db import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_summary
)


def test_save_and_retrieve_scan(tmp_path):

    database_file = tmp_path / "test.db"

    init_db(database_file)

    result = {
        "valid": True,
        "url": "https://example.com",
        "score": 0,
        "risk_level": "Low",
        "indicators": [],
        "links": []
    }

    save_scan(result, database_file)

    scans = get_recent_scans(db_path=database_file)

    assert len(scans) == 1
    assert scans[0]["target"] == "https://example.com"
    assert scans[0]["scan_type"] == "URL"


def test_save_email_scan(tmp_path):

    database_file = tmp_path / "test_email.db"

    init_db(database_file)

    result = {
        "valid": True,
        "score": 65,
        "risk_level": "High",
        "indicators": [
            {
                "name": "Urgency language",
                "points": 10,
                "description": "Urgent language detected."
            }
        ],
        "links": []
    }

    save_scan(
        result,
        database_file,
        scan_type="EMAIL"
    )

    scans = get_recent_scans(db_path=database_file)

    assert len(scans) == 1
    assert scans[0]["scan_type"] == "EMAIL"
    assert scans[0]["risk_level"] == "High"

    # Original email content is not stored
    assert scans[0]["target"] == (
        "Email content analysis (message not stored)"
    )


def test_scan_summary(tmp_path):

    database_file = tmp_path / "test_summary.db"

    init_db(database_file)

    url_result = {
        "valid": True,
        "url": "https://example.com",
        "score": 0,
        "risk_level": "Low",
        "indicators": []
    }

    email_result = {
        "valid": True,
        "score": 65,
        "risk_level": "High",
        "indicators": [],
        "links": []
    }

    save_scan(url_result, database_file)

    save_scan(
        email_result,
        database_file,
        scan_type="EMAIL"
    )

    summary = get_scan_summary(database_file)

    assert summary["total"] == 2
    assert summary["url_scans"] == 1
    assert summary["email_scans"] == 1
    assert summary["high_risk"] == 1
