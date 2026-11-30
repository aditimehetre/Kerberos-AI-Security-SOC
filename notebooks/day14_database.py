import sqlite3
import pandas as pd


print("\n===================================")
print("DAY 14 - SQLITE DATABASE")
print("===================================")


# ==========================================
# DATABASE
# ==========================================

database_file = (
    "database/kerberos_soc.db"
)


connection = sqlite3.connect(
    database_file
)


# ==========================================
# LOAD ALERT DATA
# ==========================================

df = pd.read_csv(
    "data/processed/security_alerts_all.csv"
)


# ==========================================
# CREATE EVENTS TABLE
# ==========================================

create_events_table = """
CREATE TABLE IF NOT EXISTS security_events (

    event_id INTEGER PRIMARY KEY,

    event_type INTEGER,

    login_hour INTEGER,

    tgt_requests INTEGER,

    service_ticket_requests INTEGER,

    preauth_failures INTEGER,

    data_transfer_mb REAL,

    behavioral_risk_indicator INTEGER,

    final_risk_score REAL,

    final_risk_level TEXT,

    alert_status TEXT,

    alert_reasons TEXT

)
"""


connection.execute(
    create_events_table
)


# ==========================================
# INSERT DATA
# ==========================================

events_data = df[
    [
        "event_type",
        "login_hour",
        "tgt_requests",
        "service_ticket_requests",
        "preauth_failures",
        "data_transfer_mb",
        "behavioral_risk_indicator",
        "final_risk_score",
        "final_risk_level",
        "alert_status",
        "alert_reasons"
    ]
]


events_data.to_sql(
    "security_events",
    connection,
    if_exists="replace",
    index_label="event_id"
)


# ==========================================
# CREATE ALERTS TABLE
# ==========================================

create_alerts_table = """
CREATE TABLE IF NOT EXISTS alerts (

    alert_id TEXT PRIMARY KEY,

    event_type INTEGER,

    risk_score REAL,

    risk_level TEXT,

    alert_status TEXT,

    alert_reasons TEXT

)
"""


connection.execute(
    create_alerts_table
)


# ==========================================
# LOAD ALERTS
# ==========================================

alerts = pd.read_csv(
    "data/processed/security_alerts.csv"
)


alerts_data = alerts[
    [
        "alert_id",
        "event_type",
        "final_risk_score",
        "final_risk_level",
        "alert_status",
        "alert_reasons"
    ]
].copy()


alerts_data.columns = [
    "alert_id",
    "event_type",
    "risk_score",
    "risk_level",
    "alert_status",
    "alert_reasons"
]


alerts_data.to_sql(
    "alerts",
    connection,
    if_exists="replace",
    index=False
)


# ==========================================
# DATABASE CHECK
# ==========================================

print("\n===================================")
print("DATABASE TABLES")
print("===================================")


tables = pd.read_sql_query(
    """
    SELECT name
    FROM sqlite_master
    WHERE type='table'
    """,
    connection
)


print(tables)


# ==========================================
# EVENT COUNT
# ==========================================

event_count = pd.read_sql_query(
    "SELECT COUNT(*) AS total FROM security_events",
    connection
)

print("\nTotal Security Events:")

print(
    event_count
)


# ==========================================
# ALERT COUNT
# ==========================================

alert_count = pd.read_sql_query(
    "SELECT COUNT(*) AS total FROM alerts",
    connection
)

print("\nTotal Alerts:")

print(
    alert_count
)


# ==========================================
# CLOSE
# ==========================================

connection.close()


print("\nDatabase saved:")
print(database_file)

print("\n===================================")
print("DAY 14 COMPLETE")
print("===================================")