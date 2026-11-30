"""
Idempotent schema migration for kerberos_soc.db.
Safe to run multiple times — only adds columns that are missing.
Verifies row counts before and after to confirm no data loss.
Run from project root: venv\Scripts\python.exe backend\db_migrate.py
"""
import sqlite3
import os
from datetime import datetime

DATABASE = "database/kerberos_soc.db"


def get_columns(cursor, table):
    cursor.execute(f"PRAGMA table_info({table})")
    return [row[1] for row in cursor.fetchall()]


def get_counts(cursor):
    counts = {}
    for table in ["security_events", "alerts"]:
        cursor.execute(f"SELECT COUNT(*) FROM {table}")
        counts[table] = cursor.fetchone()[0]
    return counts


def run_migration(db_path=DATABASE):
    print("=" * 60)
    print("AI-KERBEROS-SOC  SCHEMA MIGRATION")
    print("=" * 60)
    print(f"Database: {db_path}")

    if not os.path.exists(db_path):
        print(f"ERROR: Database not found at {db_path}")
        return False

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # --- Count rows BEFORE migration ---
    before = get_counts(cursor)
    print(f"\n[BEFORE] security_events: {before['security_events']} rows")
    print(f"[BEFORE] alerts         : {before['alerts']} rows")

    changes = []

    # -------------------------------------------------------
    # security_events migrations
    # -------------------------------------------------------
    se_cols = get_columns(cursor, "security_events")

    if "timestamp" not in se_cols:
        cursor.execute(
            "ALTER TABLE security_events ADD COLUMN timestamp TEXT"
        )
        # Backfill with synthetic spread over past 30 days
        # Marked NOT as real — they are estimated/synthetic timestamps
        cursor.execute("""
            UPDATE security_events
            SET timestamp = strftime(
                '%Y-%m-%dT%H:%M:%SZ',
                datetime('now', '-' || (ABS(RANDOM() % 2592000)) || ' seconds')
            )
            WHERE timestamp IS NULL
        """)
        changes.append("security_events.timestamp  (backfilled as SYNTHETIC/ESTIMATED)")

    if "username" not in se_cols:
        cursor.execute(
            "ALTER TABLE security_events ADD COLUMN username TEXT DEFAULT 'historical'"
        )
        changes.append("security_events.username  (default: 'historical')")

    if "device_id" not in se_cols:
        cursor.execute(
            "ALTER TABLE security_events ADD COLUMN device_id TEXT DEFAULT 'historical'"
        )
        changes.append("security_events.device_id  (default: 'historical')")

    if "is_live" not in se_cols:
        cursor.execute(
            "ALTER TABLE security_events ADD COLUMN is_live INTEGER DEFAULT 0"
        )
        changes.append("security_events.is_live  (0=historical, 1=live-ingested)")

    if "rf_probability" not in se_cols:
        cursor.execute(
            "ALTER TABLE security_events ADD COLUMN rf_probability REAL DEFAULT NULL"
        )
        changes.append("security_events.rf_probability  (ML output, NULL for historical)")

    if "if_anomaly_score" not in se_cols:
        cursor.execute(
            "ALTER TABLE security_events ADD COLUMN if_anomaly_score REAL DEFAULT NULL"
        )
        changes.append("security_events.if_anomaly_score  (ML output, NULL for historical)")

    # -------------------------------------------------------
    # alerts migrations
    # -------------------------------------------------------
    al_cols = get_columns(cursor, "alerts")

    if "timestamp" not in al_cols:
        cursor.execute(
            "ALTER TABLE alerts ADD COLUMN timestamp TEXT"
        )
        cursor.execute("""
            UPDATE alerts
            SET timestamp = strftime(
                '%Y-%m-%dT%H:%M:%SZ',
                datetime('now', '-' || (ABS(RANDOM() % 2592000)) || ' seconds')
            )
            WHERE timestamp IS NULL
        """)
        changes.append("alerts.timestamp  (backfilled as SYNTHETIC/ESTIMATED)")

    if "username" not in al_cols:
        cursor.execute(
            "ALTER TABLE alerts ADD COLUMN username TEXT DEFAULT 'historical'"
        )
        changes.append("alerts.username  (default: 'historical')")

    if "device_id" not in al_cols:
        cursor.execute(
            "ALTER TABLE alerts ADD COLUMN device_id TEXT DEFAULT 'historical'"
        )
        changes.append("alerts.device_id  (default: 'historical')")

    if "acknowledged" not in al_cols:
        cursor.execute(
            "ALTER TABLE alerts ADD COLUMN acknowledged INTEGER DEFAULT 0"
        )
        changes.append("alerts.acknowledged  (0=open, 1=acknowledged)")

    if "closed" not in al_cols:
        cursor.execute(
            "ALTER TABLE alerts ADD COLUMN closed INTEGER DEFAULT 0"
        )
        changes.append("alerts.closed  (0=open, 1=closed)")

    # Add index for performance
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_risk_level
        ON security_events(final_risk_level)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_timestamp
        ON security_events(timestamp)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_alerts_risk_level
        ON alerts(risk_level)
    """)

    conn.commit()

    # --- Count rows AFTER migration ---
    after = get_counts(cursor)
    conn.close()

    print(f"\n[AFTER]  security_events: {after['security_events']} rows")
    print(f"[AFTER]  alerts         : {after['alerts']} rows")

    # Verify no data loss
    if before == after:
        print("\n[OK] Row counts unchanged. No data loss.")
    else:
        print("\n[ERROR] Row count mismatch after migration!")
        return False

    if changes:
        print("\nColumns added:")
        for c in changes:
            print(f"  + {c}")
    else:
        print("\n[OK] Schema already up to date. No changes needed.")

    print("\nMigration complete.")
    return True


if __name__ == "__main__":
    success = run_migration()
    exit(0 if success else 1)
