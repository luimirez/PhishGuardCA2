
import sqlite3
import json
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent / "phishguard.db"


# ---------------------------------------
# DATABASE INITIALISATION AND MIGRATION
# ---------------------------------------

def init_db(db_path=DB_PATH):

    connection = sqlite3.connect(db_path)

    try:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL DEFAULT '',
                score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                scan_type TEXT NOT NULL DEFAULT 'URL',
                target TEXT NOT NULL DEFAULT ''
            )
        """)

        columns = {
            row[1] for row in
            connection.execute("PRAGMA table_info(scans)")
        }

        # Upgrade an existing URL-only database
        if "scan_type" not in columns:

            connection.execute("""
                ALTER TABLE scans
                ADD COLUMN scan_type TEXT NOT NULL DEFAULT 'URL'
            """)

        if "target" not in columns:

            connection.execute("""
                ALTER TABLE scans
                ADD COLUMN target TEXT NOT NULL DEFAULT ''
            """)

        # Preserve the original URL values as scan targets
        if "url" in columns:

            connection.execute("""
                UPDATE scans
                SET target = url
                WHERE target = ''
                AND url IS NOT NULL
            """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_created_at
            ON scans(created_at)
        """)

        connection.commit()

        print("PhishGuard database initialised successfully.")

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ---------------------------------------
# SAVE URL OR EMAIL SCAN
# ---------------------------------------

def save_scan(result, db_path=DB_PATH, scan_type="URL"):

    if not result.get("valid"):
        raise ValueError("Cannot save an invalid scan.")

    scan_type = scan_type.upper()

    if scan_type not in ("URL", "EMAIL"):
        raise ValueError("Invalid scan type.")

    if scan_type == "URL":

        target = result.get("url")

        if not target:
            raise ValueError("URL is missing.")

        legacy_url = target

    else:

        # Do not store original email content
        target = "Email content analysis (message not stored)"
        legacy_url = ""

    details = {
        "indicators": result.get("indicators", []),
        "links": result.get("links", [])
    }

    connection = sqlite3.connect(db_path)

    try:

        connection.execute("""
            INSERT INTO scans (
                url,
                score,
                risk_level,
                indicators_json,
                scan_type,
                target
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            legacy_url,
            result["score"],
            result["risk_level"],
            json.dumps(details),
            scan_type,
            target
        ))

        connection.commit()

    finally:

        connection.close()


# ---------------------------------------
# RETRIEVE RECENT SCANS
# ---------------------------------------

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

            stored_details = json.loads(
                scan.pop("indicators_json")
            )

            # Support older records containing a JSON list
            if isinstance(stored_details, list):

                scan["indicators"] = stored_details
                scan["links"] = []

            else:

                scan["indicators"] = stored_details.get(
                    "indicators", []
                )

                scan["links"] = stored_details.get(
                    "links", []
                )

            results.append(scan)

        return results

    finally:

        connection.close()


# ---------------------------------------
# DASHBOARD STATISTICS
# ---------------------------------------

def get_scan_summary(db_path=DB_PATH):

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    try:

        row = connection.execute("""
            SELECT
                COUNT(*) AS total,

                SUM(
                    CASE WHEN scan_type = 'URL'
                    THEN 1 ELSE 0 END
                ) AS url_scans,

                SUM(
                    CASE WHEN scan_type = 'EMAIL'
                    THEN 1 ELSE 0 END
                ) AS email_scans,

                SUM(
                    CASE WHEN risk_level = 'High'
                    THEN 1 ELSE 0 END
                ) AS high_risk

            FROM scans
        """).fetchone()

        return {
            "total": row["total"] or 0,
            "url_scans": row["url_scans"] or 0,
            "email_scans": row["email_scans"] or 0,
            "high_risk": row["high_risk"] or 0
        }

    finally:

        connection.close()
