import pandas as pd
import random


# =========================================================
# SETTINGS
# =========================================================

TOTAL_EVENTS = 500

users = [
    f"employee_{i:03d}"
    for i in range(1, 41)
]

devices = [
    f"Laptop-{i:02d}"
    for i in range(1, 41)
]


# =========================================================
# DATA GENERATION
# =========================================================

events = []


for event_id in range(1, TOTAL_EVENTS + 1):

    # Select user and device
    user_index = random.randint(0, len(users) - 1)

    user = users[user_index]
    device = devices[user_index]

    # -----------------------------------------------------
    # Decide whether this event is suspicious
    # -----------------------------------------------------

    suspicious = random.random() < 0.20

    # -----------------------------------------------------
    # NORMAL BEHAVIOUR
    # -----------------------------------------------------

    if not suspicious:

        event_type = random.choice([
            4768,
            4769,
            4771
        ])

        login_hour = random.randint(8, 18)

        tgt_requests = random.randint(1, 5)

        service_ticket_requests = random.randint(1, 8)

        preauth_failures = random.randint(0, 2)

        data_transfer_mb = random.randint(10, 150)

        privilege = random.choice([
            "User",
            "User",
            "User",
            "Admin"
        ])

        risk_label = "Normal"

    # -----------------------------------------------------
    # SUSPICIOUS BEHAVIOUR
    # -----------------------------------------------------

    else:

        event_type = random.choice([
            4768,
            4769,
            4771
        ])

        login_hour = random.choice([
            0,
            1,
            2,
            3,
            4,
            22,
            23
        ])

        tgt_requests = random.randint(8, 25)

        service_ticket_requests = random.randint(
            15,
            40
        )

        preauth_failures = random.randint(
            3,
            15
        )

        data_transfer_mb = random.randint(
            400,
            1500
        )

        privilege = random.choice([
            "User",
            "User",
            "Admin"
        ])

        risk_label = "Suspicious"


    # -----------------------------------------------------
    # Generate IP address
    # -----------------------------------------------------

    ip_address = (
        f"192.168.1."
        f"{random.randint(10, 250)}"
    )


    # -----------------------------------------------------
    # Store event
    # -----------------------------------------------------

    events.append({

        "event_id": event_id,

        "user": user,

        "device": device,

        "ip_address": ip_address,

        "event_type": event_type,

        "login_hour": login_hour,

        "tgt_requests": tgt_requests,

        "service_ticket_requests":
            service_ticket_requests,

        "preauth_failures":
            preauth_failures,

        "data_transfer_mb":
            data_transfer_mb,

        "privilege": privilege,

        "risk_label": risk_label
    })


# =========================================================
# CREATE DATAFRAME
# =========================================================

df = pd.DataFrame(events)


# =========================================================
# SAVE DATASET
# =========================================================

output_file = (
    "data/raw/"
    "kerberos_security_dataset.csv"
)

df.to_csv(
    output_file,
    index=False
)


# =========================================================
# DISPLAY RESULTS
# =========================================================

print("\n===================================")
print("DATASET GENERATION COMPLETE")
print("===================================")

print("\nTotal Events:")
print(len(df))

print("\nDataset Shape:")
print(df.shape)

print("\nRisk Distribution:")
print(df["risk_label"].value_counts())

print("\nEvent Types:")
print(df["event_type"].value_counts())

print("\nSaved File:")
print(output_file)

print("\nFirst 5 Rows:")
print(df.head())