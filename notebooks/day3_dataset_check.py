import pandas as pd

file_path = "data/raw/kerberos_events.csv"

df = pd.read_csv(file_path)

print("\n===== DATASET PREVIEW =====")
print(df.head())

print("\n===== DATASET SHAPE =====")
print(df.shape)

print("\n===== COLUMN NAMES =====")
print(df.columns.tolist())

print("\n===== DATA TYPES =====")
print(df.dtypes)

print("\n===== MISSING VALUES =====")
print(df.isnull().sum())

print("\n===== BASIC STATISTICS =====")
print(df.describe())

print("\n===== EVENT TYPES =====")
print(df["event_type"].value_counts())

print("\n===== PRIVILEGE TYPES =====")
print(df["privilege"].value_counts())