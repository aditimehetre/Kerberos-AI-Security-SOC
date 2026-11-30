import pandas as pd
import joblib

from sklearn.metrics import classification_report, confusion_matrix


# ==========================================
# LOAD DATASET
# ==========================================

input_file = "data/processed/kerberos_feature_engineered.csv"

df = pd.read_csv(input_file)

print("\n===================================")
print("DAY 9 - HYBRID AI DETECTION")
print("===================================")

print("\nDataset Shape:")
print(df.shape)


# ==========================================
# FEATURE COLUMNS
# ==========================================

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


# ==========================================
# LOAD AI MODELS
# ==========================================

print("\n===================================")
print("LOADING AI MODELS")
print("===================================")

random_forest = joblib.load(
    "models/random_forest_kerberos.pkl"
)

isolation_forest = joblib.load(
    "models/isolation_forest_kerberos.pkl"
)

print("Random Forest: Loaded")
print("Isolation Forest: Loaded")


# ==========================================
# RANDOM FOREST PREDICTION
# ==========================================

print("\n===================================")
print("RANDOM FOREST ANALYSIS")
print("===================================")

rf_probability = random_forest.predict_proba(X)[:, 1]

rf_prediction = random_forest.predict(X)

print("Random Forest predictions generated.")


# ==========================================
# ISOLATION FOREST ANALYSIS
# ==========================================

print("\n===================================")
print("ISOLATION FOREST ANALYSIS")
print("===================================")

if_prediction = isolation_forest.predict(X)

if_anomaly_score = -isolation_forest.score_samples(X)

print("Isolation Forest predictions generated.")


# ==========================================
# CONVERT ISOLATION RESULT
# ==========================================

if_anomaly = (if_prediction == -1).astype(int)


# ==========================================
# NORMALIZE ANOMALY SCORE
# ==========================================

min_score = if_anomaly_score.min()
max_score = if_anomaly_score.max()

normalized_anomaly_score = (
    (if_anomaly_score - min_score)
    / (max_score - min_score)
)


# ==========================================
# BEHAVIORAL SCORE
# ==========================================

behavioral_score = (
    df["behavioral_risk_indicator"] / 5
)


# ==========================================
# HYBRID RISK SCORE
# ==========================================

hybrid_score = (
    (rf_probability * 0.40)
    +
    (normalized_anomaly_score * 0.35)
    +
    (behavioral_score * 0.25)
)


# Convert to 0-100

hybrid_risk_score = (
    hybrid_score * 100
)


# ==========================================
# HYBRID CLASSIFICATION
# ==========================================

hybrid_prediction = (
    hybrid_risk_score >= 50
).astype(int)


# ==========================================
# ADD RESULTS TO DATAFRAME
# ==========================================

df["rf_probability"] = rf_probability

df["rf_prediction"] = rf_prediction

df["if_anomaly"] = if_anomaly

df["if_anomaly_score"] = if_anomaly_score

df["normalized_anomaly_score"] = (
    normalized_anomaly_score
)

df["behavioral_score"] = behavioral_score

df["hybrid_risk_score"] = hybrid_risk_score

df["hybrid_prediction"] = hybrid_prediction


# ==========================================
# RISK LEVEL
# ==========================================

def get_risk_level(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 60:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    else:
        return "LOW"


df["risk_level"] = (
    df["hybrid_risk_score"]
    .apply(get_risk_level)
)


# ==========================================
# FINAL DETECTION LABEL
# ==========================================

df["hybrid_label"] = (
    df["hybrid_prediction"]
    .map({
        0: "Normal",
        1: "Suspicious"
    })
)


# ==========================================
# DISPLAY RESULTS
# ==========================================

print("\n===================================")
print("HYBRID DETECTION RESULTS")
print("===================================")

result_columns = [
    "risk_label",
    "rf_probability",
    "if_anomaly",
    "behavioral_score",
    "hybrid_risk_score",
    "risk_level",
    "hybrid_label"
]

print(
    df[result_columns].head(20)
)


# ==========================================
# RISK LEVEL DISTRIBUTION
# ==========================================

print("\n===================================")
print("RISK LEVEL DISTRIBUTION")
print("===================================")

print(
    df["risk_level"].value_counts()
)


# ==========================================
# HYBRID MODEL EVALUATION
# ==========================================

actual = df["risk_label"].map({
    "Normal": 0,
    "Suspicious": 1
})

print("\n===================================")
print("HYBRID MODEL EVALUATION")
print("===================================")

print("\nConfusion Matrix:")

print(
    confusion_matrix(
        actual,
        hybrid_prediction
    )
)

print("\nClassification Report:")

print(
    classification_report(
        actual,
        hybrid_prediction,
        target_names=[
            "Normal",
            "Suspicious"
        ]
    )
)


# ==========================================
# HIGH RISK EVENTS
# ==========================================

high_risk = df[
    df["hybrid_risk_score"] >= 60
].sort_values(
    by="hybrid_risk_score",
    ascending=False
)


print("\n===================================")
print("TOP HIGH RISK EVENTS")
print("===================================")

print(
    high_risk[
        [
            "event_type",
            "login_hour",
            "data_transfer_mb",
            "behavioral_risk_indicator",
            "hybrid_risk_score",
            "risk_level"
        ]
    ].head(10)
)


# ==========================================
# SAVE RESULTS
# ==========================================

output_file = (
    "data/processed/"
    "kerberos_hybrid_results.csv"
)

df.to_csv(
    output_file,
    index=False
)


# ==========================================
# FINAL
# ==========================================

print("\n===================================")
print("DAY 9 COMPLETE")
print("===================================")

print("Hybrid Results Saved:")
print(output_file)