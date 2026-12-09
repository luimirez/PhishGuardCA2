import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "phishguard.db"

def init_db(db_path=DB_PATH):
    connection = sqlite3.connect(db_path)

    try:
        connection.execute("""
        CREATE TABLE IF NOT EXISTS SCANS (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        indicators_json TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """)
        connection.commit()
    finally:
        connection.close()

def save_scan(result, db_path=DB_PATH):
    if not result.get("valid"):
        raise ValueError("Only valid analysis results can be saved.")

    connection = sqlite3.connect(db_path)

    try:
        connection.execute("""
        INSERT INTO scans
        (url, score, risk_level, indicators_json)
        VALUES (?, ?, ?, ?)
        """, (
            result["url"],
            result["score"],
            result["risk_level"],
            json.dumps(result["indicators"])
        ))

        connection.commit()
    finally:
        connection.close()

def get_recent_scans(limit=10, db_path=DB_PATH):
    limit = max(1, min(int(limit), 100))

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    try:
        rows = connection.execute("""
        SELECT *
        FROM scans
        ORDER BY id DESC
        LIMIT ?
        """, (limit,)).fetchall()

        results = []

        for row in rows:
            scan = dict(row)
            scan["indicators"] = json.loads(
                scan.pop("indicators_json")
            )
            results.append(scan)

        return results

    finally:
        connection.close()
