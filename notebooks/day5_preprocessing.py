import pandas as pd
from sklearn.preprocessing import LabelEncoder


# =========================================================
# 1. LOAD RAW DATASET
# =========================================================

input_file = "data/raw/kerberos_security_dataset.csv"

df = pd.read_csv(input_file)

print("\n===================================")
print("RAW DATASET")
print("===================================")

print("Shape:", df.shape)

print("\nColumns:")
print(df.columns.tolist())


# =========================================================
# 2. CHECK MISSING VALUES
# =========================================================

print("\n===================================")
print("MISSING VALUES")
print("===================================")

print(df.isnull().sum())


# =========================================================
# 3. REMOVE DUPLICATE ROWS
# =========================================================

duplicates = df.duplicated().sum()

print("\nDuplicate Rows:", duplicates)

df = df.drop_duplicates()

print("Shape after removing duplicates:", df.shape)


# =========================================================
# 4. ENCODE CATEGORICAL COLUMNS
# =========================================================

print("\n===================================")
print("ENCODING CATEGORICAL DATA")
print("===================================")

label_encoder = LabelEncoder()

df["privilege_encoded"] = label_encoder.fit_transform(
    df["privilege"]
)

df["risk_label_encoded"] = label_encoder.fit_transform(
    df["risk_label"]
)


# =========================================================
# 5. SELECT AI FEATURES
# =========================================================

features = [
    "event_type",
    "login_hour",
    "tgt_requests",
    "service_ticket_requests",
    "preauth_failures",
    "data_transfer_mb",
    "privilege_encoded"
]

X = df[features]

y = df["risk_label_encoded"]


# =========================================================
# 6. DISPLAY PROCESSED DATA
# =========================================================

print("\n===================================")
print("AI FEATURES")
print("===================================")

print(X.head())

print("\nFeature Shape:")
print(X.shape)

print("\nTarget Shape:")
print(y.shape)


# =========================================================
# 7. CREATE PROCESSED DATASET
# =========================================================

processed_df = X.copy()

processed_df["risk_label"] = y


# =========================================================
# 8. SAVE PROCESSED DATASET
# =========================================================

output_file = (
    "data/processed/"
    "kerberos_processed.csv"
)

processed_df.to_csv(
    output_file,
    index=False
)


# =========================================================
# 9. FINAL INFORMATION
# =========================================================

print("\n===================================")
print("PREPROCESSING COMPLETE")
print("===================================")

print("Processed Dataset Shape:")
print(processed_df.shape)

print("\nSaved File:")
print(output_file)

print("\nFinal Columns:")
print(processed_df.columns.tolist())