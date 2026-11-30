import pandas as pd


print("\n===================================")
print("DAY 12 - ALERT ENGINE")
print("===================================")


# ==========================================
# LOAD RISK DATA
# ==========================================

df = pd.read_csv(
    "data/processed/kerberos_risk_scores.csv"
)


# ==========================================
# ALERT FUNCTION
# ==========================================

def generate_alert(row):

    score = row["final_risk_score"]

    if score >= 80:
        return "CRITICAL ALERT"

    elif score >= 60:
        return "HIGH ALERT"

    elif score >= 30:
        return "MEDIUM ALERT"

    else:
        return "NO ALERT"


df["alert_status"] = (
    df.apply(
        generate_alert,
        axis=1
    )
)


# ==========================================
# ALERT REASONS
# ==========================================

def generate_reasons(row):

    reasons = []

    if row["unusual_login"] == 1:
        reasons.append(
            "Unusual login time"
        )

    if row["high_ticket_activity"] == 1:
        reasons.append(
            "High service-ticket activity"
        )

    if row["high_failure_activity"] == 1:
        reasons.append(
            "Multiple pre-authentication failures"
        )

    if row["large_data_transfer"] == 1:
        reasons.append(
            "Large data transfer"
        )

    if row["high_auth_activity"] == 1:
        reasons.append(
            "Abnormal authentication activity"
        )

    if len(reasons) == 0:
        reasons.append(
            "No significant abnormal indicators"
        )

    return "; ".join(reasons)


df["alert_reasons"] = (
    df.apply(
        generate_reasons,
        axis=1
    )
)


# ==========================================
# ALERT ID
# ==========================================

df["alert_id"] = [
    f"ALERT-{i:04d}"
    for i in range(1, len(df) + 1)
]


# ==========================================
# ALERT DATA
# ==========================================

alerts = df[
    df["alert_status"] != "NO ALERT"
].copy()


# ==========================================
# SORT
# ==========================================

alerts = alerts.sort_values(
    by="final_risk_score",
    ascending=False
)


# ==========================================
# DISPLAY
# ==========================================

print("\n===================================")
print("SECURITY ALERTS")
print("===================================")

print(
    alerts[
        [
            "alert_id",
            "event_type",
            "final_risk_score",
            "final_risk_level",
            "alert_status",
            "alert_reasons"
        ]
    ].head(20)
)


# ==========================================
# ALERT COUNT
# ==========================================

print("\n===================================")
print("ALERT DISTRIBUTION")
print("===================================")

print(
    alerts["alert_status"].value_counts()
)


# ==========================================
# SAVE ALL EVENTS
# ==========================================

df.to_csv(
    "data/processed/security_alerts_all.csv",
    index=False
)


# ==========================================
# SAVE ONLY ALERTS
# ==========================================

alerts.to_csv(
    "data/processed/security_alerts.csv",
    index=False
)


print("\nSaved:")
print("data/processed/security_alerts_all.csv")
print("data/processed/security_alerts.csv")

print("\n===================================")
print("DAY 12 COMPLETE")
print("===================================")