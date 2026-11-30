import pandas as pd
import shap
import matplotlib.pyplot as plt
import joblib

print("\n===================================")
print("DAY 13 - SHAP EXPLAINABILITY")
print("===================================")

df = pd.read_csv(
    "data/processed/kerberos_feature_engineered.csv"
)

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

model = joblib.load(
    "models/random_forest_kerberos.pkl"
)

print("\nRandom Forest loaded.")

explainer = shap.TreeExplainer(model)

shap_values = explainer.shap_values(X)

print("\nSHAP output shape:")
print(type(shap_values))

# ===================================
# HANDLE DIFFERENT SHAP VERSIONS
# ===================================

if isinstance(shap_values, list):

    # Older SHAP versions
    suspicious_values = shap_values[1]

else:

    # Newer SHAP versions
    suspicious_values = shap_values

    # If output has 3 dimensions:
    # (samples, features, classes)
    if len(suspicious_values.shape) == 3:

        suspicious_values = suspicious_values[:, :, 1]

print("\nFinal SHAP shape:")
print(suspicious_values.shape)

# ===================================
# SHAP SUMMARY PLOT
# ===================================

print("\n===================================")
print("GENERATING SHAP ANALYSIS")
print("===================================")

plt.figure()

shap.summary_plot(
    suspicious_values,
    X,
    show=False
)

plt.tight_layout()

plt.savefig(
    "data/processed/shap_summary.png",
    bbox_inches="tight"
)

plt.close()

# ===================================
# FEATURE IMPORTANCE
# ===================================

importance = pd.DataFrame({
    "Feature": feature_columns,
    "Mean_SHAP_Importance": abs(
        suspicious_values
    ).mean(axis=0)
})

importance = importance.sort_values(
    by="Mean_SHAP_Importance",
    ascending=False
)

print("\n===================================")
print("TOP EXPLANATION FEATURES")
print("===================================")

print(
    importance.head(10).to_string(index=False)
)

importance.to_csv(
    "data/processed/shap_feature_importance.csv",
    index=False
)

print("\n===================================")
print("FILES SAVED")
print("===================================")

print("data/processed/shap_summary.png")
print("data/processed/shap_feature_importance.csv")

print("\n===================================")
print("DAY 13 COMPLETE")
print("===================================")