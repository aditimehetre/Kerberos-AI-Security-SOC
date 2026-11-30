import pandas as pd
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)


print("\n===================================")
print("DAY 10 - MODEL EVALUATION")
print("===================================")


# ==========================================
# LOAD DATA
# ==========================================

df = pd.read_csv(
    "data/processed/kerberos_hybrid_results.csv"
)


# ==========================================
# ACTUAL LABEL
# ==========================================

actual = df["risk_label"].map({
    "Normal": 0,
    "Suspicious": 1
})


# ==========================================
# RANDOM FOREST
# ==========================================

rf_prediction = df["rf_prediction"]


# ==========================================
# ISOLATION FOREST
# ==========================================

if_prediction = df["if_anomaly"]


# ==========================================
# HYBRID
# ==========================================

hybrid_prediction = df["hybrid_prediction"]


# ==========================================
# FUNCTION
# ==========================================

def evaluate_model(name, prediction):

    accuracy = accuracy_score(actual, prediction)
    precision = precision_score(actual, prediction)
    recall = recall_score(actual, prediction)
    f1 = f1_score(actual, prediction)

    return {
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    }


# ==========================================
# EVALUATION
# ==========================================

results = []

results.append(
    evaluate_model(
        "Random Forest",
        rf_prediction
    )
)

results.append(
    evaluate_model(
        "Isolation Forest",
        if_prediction
    )
)

results.append(
    evaluate_model(
        "Hybrid Detection",
        hybrid_prediction
    )
)


results_df = pd.DataFrame(results)


# ==========================================
# DISPLAY
# ==========================================

print("\n===================================")
print("MODEL COMPARISON")
print("===================================")

print(
    results_df.to_string(index=False)
)


# ==========================================
# SAVE RESULTS
# ==========================================

results_df.to_csv(
    "data/processed/model_evaluation.csv",
    index=False
)


# ==========================================
# GRAPH
# ==========================================

results_df.set_index("Model")[
    ["Accuracy", "Precision", "Recall", "F1 Score"]
].plot(
    kind="bar",
    figsize=(10, 6)
)

plt.title("AI Model Performance Comparison")
plt.ylabel("Score")
plt.ylim(0, 1.1)
plt.xticks(rotation=0)
plt.tight_layout()

plt.savefig(
    "data/processed/model_comparison.png"
)

plt.close()


print("\nEvaluation saved:")
print("data/processed/model_evaluation.csv")

print("\nGraph saved:")
print("data/processed/model_comparison.png")

print("\n===================================")
print("DAY 10 COMPLETE")
print("===================================")import pandas as pd
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)


print("\n===================================")
print("DAY 10 - MODEL EVALUATION")
print("===================================")


# ==========================================
# LOAD DATA
# ==========================================

df = pd.read_csv(
    "data/processed/kerberos_hybrid_results.csv"
)


# ==========================================
# ACTUAL LABEL
# ==========================================

actual = df["risk_label"].map({
    "Normal": 0,
    "Suspicious": 1
})


# ==========================================
# RANDOM FOREST
# ==========================================

rf_prediction = df["rf_prediction"]


# ==========================================
# ISOLATION FOREST
# ==========================================

if_prediction = df["if_anomaly"]


# ==========================================
# HYBRID
# ==========================================

hybrid_prediction = df["hybrid_prediction"]


# ==========================================
# FUNCTION
# ==========================================

def evaluate_model(name, prediction):

    accuracy = accuracy_score(actual, prediction)
    precision = precision_score(actual, prediction)
    recall = recall_score(actual, prediction)
    f1 = f1_score(actual, prediction)

    return {
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    }


# ==========================================
# EVALUATION
# ==========================================

results = []

results.append(
    evaluate_model(
        "Random Forest",
        rf_prediction
    )
)

results.append(
    evaluate_model(
        "Isolation Forest",
        if_prediction
    )
)

results.append(
    evaluate_model(
        "Hybrid Detection",
        hybrid_prediction
    )
)


results_df = pd.DataFrame(results)


# ==========================================
# DISPLAY
# ==========================================

print("\n===================================")
print("MODEL COMPARISON")
print("===================================")

print(
    results_df.to_string(index=False)
)


# ==========================================
# SAVE RESULTS
# ==========================================

results_df.to_csv(
    "data/processed/model_evaluation.csv",
    index=False
)


# ==========================================
# GRAPH
# ==========================================

results_df.set_index("Model")[
    ["Accuracy", "Precision", "Recall", "F1 Score"]
].plot(
    kind="bar",
    figsize=(10, 6)
)

plt.title("AI Model Performance Comparison")
plt.ylabel("Score")
plt.ylim(0, 1.1)
plt.xticks(rotation=0)
plt.tight_layout()

plt.savefig(
    "data/processed/model_comparison.png"
)

plt.close()


print("\nEvaluation saved:")
print("data/processed/model_evaluation.csv")

print("\nGraph saved:")
print("data/processed/model_comparison.png")

print("\n===================================")
print("DAY 10 COMPLETE")
print("===================================")