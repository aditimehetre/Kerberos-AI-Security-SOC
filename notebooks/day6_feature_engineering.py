import pandas as pd


# =========================================================
# 1. LOAD RAW SECURITY DATA
# =========================================================

input_file = "data/raw/kerberos_security_dataset.csv"

df = pd.read_csv(input_file)

print("\n===================================")
print("LOADING SECURITY DATA")
print("===================================")

print("Original Shape:", df.shape)


# =========================================================
# 2. AUTHENTICATION INTENSITY
# =========================================================
# Total Kerberos authentication-related activity

df["auth_intensity"] = (
    df["tgt_requests"]
    + df["service_ticket_requests"]
)


# =========================================================
# 3. TICKET RATIO
# =========================================================
# Service tickets compared with TGT requests

df["ticket_ratio"] = (
    df["service_ticket_requests"]
    / (df["tgt_requests"] + 1)
)


# =========================================================
# 4. AUTHENTICATION FAILURE RATE
# =========================================================
# Pre-auth failures compared with total authentication activity

df["failure_rate"] = (
    df["preauth_failures"]
    / (df["auth_intensity"] + 1)
)


# =========================================================
# 5. UNUSUAL LOGIN TIME
# =========================================================
# Normal enterprise activity is assumed to be
# between 8 AM and 6 PM for this synthetic dataset.

df["unusual_login"] = (
    (df["login_hour"] < 8)
    |
    (df["login_hour"] > 18)
).astype(int)


# =========================================================
# 6. HIGH TICKET ACTIVITY
# =========================================================

df["high_ticket_activity"] = (
    df["service_ticket_requests"] > 15
).astype(int)


# =========================================================
# 7. HIGH AUTHENTICATION FAILURE
# =========================================================

df["high_failure_activity"] = (
    df["preauth_failures"] > 5
).astype(int)


# =========================================================
# 8. LARGE DATA TRANSFER
# =========================================================

df["large_data_transfer"] = (
    df["data_transfer_mb"] > 400
).astype(int)


# =========================================================
# 9. HIGH AUTHENTICATION ACTIVITY
# =========================================================

df["high_auth_activity"] = (
    df["auth_intensity"] > 20
).astype(int)


# =========================================================
# 10. COMBINED BEHAVIOURAL RISK INDICATOR
# =========================================================

df["behavioral_risk_indicator"] = (
    df["unusual_login"]
    + df["high_ticket_activity"]
    + df["high_failure_activity"]
    + df["large_data_transfer"]
    + df["high_auth_activity"]
)


# =========================================================
# 11. SELECT AI FEATURES
# =========================================================

feature_columns = [
    "event_type",
    "login_hour",
    "tgt_requests",
    "service_ticket_requests",
    "preauth_failures",
    "data_transfer_mb",
    "auth_intensity",
    "ticket_ratio",
    "failure_rate",
    "unusual_login",
    "high_ticket_activity",
    "high_failure_activity",
    "large_data_transfer",
    "high_auth_activity",
    "behavioral_risk_indicator"
]


X = df[feature_columns]


# =========================================================
# 12. ADD TARGET LABEL
# =========================================================

X["risk_label"] = df["risk_label"]


# =========================================================
# 13. DISPLAY RESULTS
# =========================================================

print("\n===================================")
print("ENGINEERED FEATURES")
print("===================================")

print(X.head())

print("\nFeature Shape:")
print(X.shape)


# =========================================================
# 14. DISPLAY RISK INDICATORS
# =========================================================

print("\n===================================")
print("BEHAVIOURAL RISK INDICATORS")
print("===================================")

print(
    df["behavioral_risk_indicator"]
    .value_counts()
    .sort_index()
)


# =========================================================
# 15. SAVE FEATURE-ENGINEERED DATA
# =========================================================

output_file = (
    "data/processed/"
    "kerberos_feature_engineered.csv"
)

X.to_csv(
    output_file,
    index=False
)


# =========================================================
# 16. FINAL OUTPUT
# =========================================================

print("\n===================================")
print("DAY 6 COMPLETE")
print("===================================")

print("Saved File:")
print(output_file)

print("\nFinal Shape:")
print(X.shape)

print("\nFinal Columns:")
print(X.columns.tolist())