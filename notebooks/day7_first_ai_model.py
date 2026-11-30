import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib


# ==========================================
# LOAD DATASET
# ==========================================

input_file = "data/processed/kerberos_feature_engineered.csv"

df = pd.read_csv(input_file)

print("\n===================================")
print("DAY 7 - FIRST AI MODEL")
print("===================================")

print("\nDataset Shape:")
print(df.shape)

print("\nDataset Preview:")
print(df.head())


# ==========================================
# TARGET ENCODING
# ==========================================

df["risk_label"] = df["risk_label"].map({
    "Normal": 0,
    "Suspicious": 1
})

print("\n===================================")
print("TARGET DISTRIBUTION")
print("===================================")

print(df["risk_label"].value_counts())


# ==========================================
# SELECT FEATURES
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

y = df["risk_label"]


print("\n===================================")
print("FEATURES")
print("===================================")

print("Feature Shape:", X.shape)
print("Target Shape:", y.shape)


# ==========================================
# TRAIN TEST SPLIT
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\n===================================")
print("TRAIN TEST SPLIT")
print("===================================")

print("Training Samples:", len(X_train))
print("Testing Samples:", len(X_test))


# ==========================================
# CREATE RANDOM FOREST MODEL
# ==========================================

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42
)


# ==========================================
# TRAIN MODEL
# ==========================================

print("\n===================================")
print("TRAINING AI MODEL")
print("===================================")

model.fit(X_train, y_train)

print("Model Training Complete!")


# ==========================================
# PREDICTIONS
# ==========================================

y_pred = model.predict(X_test)


# ==========================================
# MODEL EVALUATION
# ==========================================

accuracy = accuracy_score(y_test, y_pred)

print("\n===================================")
print("MODEL PERFORMANCE")
print("===================================")

print("Accuracy:", accuracy)

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        y_pred,
        target_names=["Normal", "Suspicious"]
    )
)

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))


# ==========================================
# FEATURE IMPORTANCE
# ==========================================

importance = pd.DataFrame({
    "Feature": feature_columns,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print("\n===================================")
print("TOP AI FEATURES")
print("===================================")

print(importance.head(10))


# ==========================================
# SAVE MODEL
# ==========================================

model_file = "models/random_forest_kerberos.pkl"

joblib.dump(model, model_file)

print("\n===================================")
print("MODEL SAVED")
print("===================================")

print("Saved Model:")
print(model_file)

print("\n===================================")
print("DAY 7 COMPLETE")
print("===================================")