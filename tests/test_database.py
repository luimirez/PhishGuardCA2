from database.db import init_db, save_scan, get_recent_scans

def test_save_and_retrieve_scan(tmp_path):

    database_file = tmp_path / "test.db"

    init_db(database_file)

    result = {
        "valid": True,
        "url": "https://example.com",
        "score": 0,
        "risk_level": "Low",
        "indicators": []
    }

    save_scan(result, database_file)

    scans = get_recent_scans(
        db_path=database_file
    )

    assert len(scans) == 1
    assert scans[0]["url"] == "https://example.com"
    assert scans[0]["risk_level"] == "Low"