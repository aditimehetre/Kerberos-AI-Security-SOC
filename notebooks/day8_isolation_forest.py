import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix

import joblib


# ==========================================
# LOAD DATASET
# ==========================================

input_file = "data/processed/kerberos_feature_engineered.csv"

df = pd.read_csv(input_file)

print("\n===================================")
print("DAY 8 - ISOLATION FOREST")
print("===================================")

print("\nDataset Shape:")
print(df.shape)


# ==========================================
# FEATURES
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


print("\n===================================")
print("FEATURE DATA")
print("===================================")

print("Feature Shape:", X.shape)


# ==========================================
# CREATE ISOLATION FOREST
# ==========================================

model = IsolationForest(
    n_estimators=100,
    contamination=0.20,
    random_state=42
)


# ==========================================
# TRAIN MODEL
# ==========================================

print("\n===================================")
print("TRAINING ISOLATION FOREST")
print("===================================")

model.fit(X)

print("Isolation Forest Training Complete!")


# ==========================================
# PREDICTIONS
# ==========================================

predictions = model.predict(X)


# Isolation Forest:
#  1  = Normal
# -1  = Anomaly

df["anomaly_prediction"] = predictions


# ==========================================
# CONVERT TO EASY LABELS
# ==========================================

df["anomaly_label"] = df["anomaly_prediction"].map({
    1: "Normal",
    -1: "Anomaly"
})


# ==========================================
# ANOMALY SCORE
# ==========================================

df["anomaly_score"] = -model.score_samples(X)


# ==========================================
# DISPLAY RESULTS
# ==========================================

print("\n===================================")
print("ANOMALY DISTRIBUTION")
print("===================================")

print(
    df["anomaly_label"].value_counts()
)


print("\n===================================")
print("SAMPLE ANOMALY RESULTS")
print("===================================")

print(
    df[
        [
            "event_type",
            "login_hour",
            "data_transfer_mb",
            "behavioral_risk_indicator",
            "risk_label",
            "anomaly_label",
            "anomaly_score"
        ]
    ].head(20)
)


# ==========================================
# COMPARE WITH ORIGINAL LABEL
# ==========================================

actual = df["risk_label"].map({
    "Normal": 0,
    "Suspicious": 1
})

predicted = df["anomaly_prediction"].map({
    1: 0,
    -1: 1
})


print("\n===================================")
print("ISOLATION FOREST EVALUATION")
print("===================================")

print("\nConfusion Matrix:")
print(
    confusion_matrix(
        actual,
        predicted
    )
)

print("\nClassification Report:")

print(
    classification_report(
        actual,
        predicted,
        target_names=[
            "Normal",
            "Suspicious"
        ]
    )
)


# ==========================================
# SAVE RESULTS
# ==========================================

output_file = "data/processed/kerberos_anomaly_results.csv"

df.to_csv(
    output_file,
    index=False
)


# ==========================================
# SAVE MODEL
# ==========================================

model_file = "models/isolation_forest_kerberos.pkl"

joblib.dump(
    model,
    model_file
)


# ==========================================
# FINAL OUTPUT
# ==========================================

print("\n===================================")
print("MODEL SAVED")
print("===================================")

print("Model:")
print(model_file)

print("\nResults:")
print(output_file)

print("\n===================================")
print("DAY 8 COMPLETE")
print("===================================")