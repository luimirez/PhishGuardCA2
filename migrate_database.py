
import sqlite3
from database.db import DB_PATH

print("Starting PhishGuard database migration...")
print("Database:", DB_PATH)

connection = sqlite3.connect(DB_PATH)

try:
    columns = {
        row[1] for row in
        connection.execute("PRAGMA table_info(scans)")
    }

    print("Original columns:", sorted(columns))

    if "url" not in columns:
        raise RuntimeError("Expected legacy URL column was not found.")

    if "scan_type" not in columns:
        connection.execute("""
            ALTER TABLE scans
            ADD COLUMN scan_type TEXT NOT NULL DEFAULT 'URL'
        """)
        print("Added scan_type.")

    if "target" not in columns:
        connection.execute("""
            ALTER TABLE scans
            ADD COLUMN target TEXT NOT NULL DEFAULT ''
        """)
        connection.execute("""
            UPDATE scans
            SET target = url
            WHERE target = ''
        """)
        print("Added target and preserved existing URLs.")

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_scans_created_at
        ON scans(created_at)
    """)

    connection.commit()

    print("\nMigration completed!")

    print("Updated columns:")

    for column in connection.execute("PRAGMA table_info(scans)"):
        print(column[1])

    print(
        "\nTotal records:",
        connection.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]
    )

    print("\nLatest records:")

    for record in connection.execute("""
        SELECT id, scan_type, target, score, risk_level
        FROM scans
        ORDER BY id DESC
        LIMIT 3
    """):
        print(record)

except Exception:
    connection.rollback()
    raise

finally:
    connection.close()
