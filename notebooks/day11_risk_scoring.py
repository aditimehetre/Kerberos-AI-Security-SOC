import pandas as pd


print("\n===================================")
print("DAY 11 - RISK SCORING ENGINE")
print("===================================")


# ==========================================
# LOAD HYBRID RESULTS
# ==========================================

df = pd.read_csv(
    "data/processed/kerberos_hybrid_results.csv"
)


# ==========================================
# INDIVIDUAL RISK COMPONENTS
# ==========================================

df["authentication_risk"] = (
    df["rf_probability"] * 30
)


df["anomaly_risk"] = (
    df["normalized_anomaly_score"] * 25
)


df["behavioral_risk"] = (
    df["behavioral_score"] * 20
)


df["data_transfer_risk"] = (
    (df["data_transfer_mb"] / 1500)
    .clip(0, 1)
    * 15
)


df["preauth_risk"] = (
    (df["preauth_failures"] / 15)
    .clip(0, 1)
    * 10
)


# ==========================================
# FINAL RISK SCORE
# ==========================================

df["final_risk_score"] = (
    df["authentication_risk"]
    + df["anomaly_risk"]
    + df["behavioral_risk"]
    + df["data_transfer_risk"]
    + df["preauth_risk"]
)


df["final_risk_score"] = (
    df["final_risk_score"]
    .clip(0, 100)
    .round(2)
)


# ==========================================
# RISK LEVEL
# ==========================================

def risk_level(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 60:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    else:
        return "LOW"


df["final_risk_level"] = (
    df["final_risk_score"]
    .apply(risk_level)
)


# ==========================================
# DISPLAY
# ==========================================

print("\n===================================")
print("RISK SCORE RESULTS")
print("===================================")

print(
    df[
        [
            "risk_label",
            "authentication_risk",
            "anomaly_risk",
            "behavioral_risk",
            "data_transfer_risk",
            "preauth_risk",
            "final_risk_score",
            "final_risk_level"
        ]
    ].head(20)
)


# ==========================================
# DISTRIBUTION
# ==========================================

print("\n===================================")
print("RISK LEVEL DISTRIBUTION")
print("===================================")

print(
    df["final_risk_level"].value_counts()
)


# ==========================================
# SAVE
# ==========================================

output_file = (
    "data/processed/"
    "kerberos_risk_scores.csv"
)

df.to_csv(
    output_file,
    index=False
)


print("\nSaved:")
print(output_file)

print("\n===================================")
print("DAY 11 COMPLETE")
print("===================================")