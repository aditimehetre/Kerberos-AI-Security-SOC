"""
Phase 1: Create verified backup of kerberos_soc.db before any migration.
Run from project root: venv\Scripts\python.exe backend\db_backup.py
"""
import shutil
import sqlite3
import os
from datetime import datetime

SOURCE = "database/kerberos_soc.db"
BACKUP = f"database/kerberos_soc_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"


def verify_db(path, label):
    conn = sqlite3.connect(path)
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [r[0] for r in cursor.fetchall()]
    counts = {}
    for t in tables:
        cursor.execute(f"SELECT COUNT(*) FROM {t}")
        counts[t] = cursor.fetchone()[0]
    conn.close()
    print(f"\n[{label}] Tables: {tables}")
    for t, c in counts.items():
        print(f"  {t}: {c} rows")
    return counts


if __name__ == "__main__":
    if not os.path.exists(SOURCE):
        print(f"ERROR: Source database not found at {SOURCE}")
        exit(1)

    print("=" * 60)
    print("AI-KERBEROS-SOC  DATABASE BACKUP")
    print("=" * 60)

    # Verify source before backup
    print("\nVerifying source database...")
    source_counts = verify_db(SOURCE, "SOURCE")

    # Copy
    shutil.copy2(SOURCE, BACKUP)
    print(f"\nBackup created: {BACKUP}")

    # Verify backup matches
    print("\nVerifying backup integrity...")
    backup_counts = verify_db(BACKUP, "BACKUP")

    # Compare
    match = source_counts == backup_counts
    if match:
        print("\n✅ BACKUP VERIFIED — row counts match exactly.")
    else:
        print("\n❌ BACKUP MISMATCH — manual inspection required.")
        exit(1)

    print(f"\nBackup file size: {os.path.getsize(BACKUP):,} bytes")
    print("Backup complete. Safe to proceed with migration.")
