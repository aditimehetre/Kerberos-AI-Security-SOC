"""
AI-Kerberos-SOC — Live Event Generator  v2.0
Sends simulated Kerberos security events to the FastAPI backend.

Usage:
    python day18_live_event_generator.py [--url URL] [--interval SECONDS] [--count N]

Examples:
    python day18_live_event_generator.py
    python day18_live_event_generator.py --interval 3 --count 20
    python day18_live_event_generator.py --url http://127.0.0.1:8000/api/live-event --interval 2

Press Ctrl+C to stop.
"""

import argparse
import random
import time
import sys

try:
    import requests
except ImportError:
    print("ERROR: 'requests' package is not installed. Run: pip install requests")
    sys.exit(1)

# ── CLI Arguments ──────────────────────────────────────────────────────────────
parser = argparse.ArgumentParser(description="AI-Kerberos-SOC Live Event Generator")
parser.add_argument(
    "--url",
    default="http://127.0.0.1:8000/api/live-event",
    help="Backend live-event endpoint URL (default: http://127.0.0.1:8000/api/live-event)",
)
parser.add_argument(
    "--interval",
    type=float,
    default=5.0,
    help="Seconds between events (default: 5)",
)
parser.add_argument(
    "--count",
    type=int,
    default=0,
    help="Number of events to send then stop (0 = run indefinitely)",
)
args = parser.parse_args()

# ── Event Data Pools ───────────────────────────────────────────────────────────
USERS = ["alice", "bob", "charlie", "david", "admin", "svc_backup", "guest"]
DEVICES = ["LAPTOP-01", "LAPTOP-02", "DESKTOP-01", "SERVER-01", "DC-01"]
EVENT_TYPES = [4768, 4769, 4771]   # integers — as required by the API

# ── Event Generator ────────────────────────────────────────────────────────────
def generate_event() -> dict:
    """Generate a realistic-looking Kerberos event payload."""
    event_type = random.choice(EVENT_TYPES)

    # Occasionally inject a suspicious high-risk event
    suspicious = random.random() < 0.15

    return {
        "event_type": event_type,                              # int, not string
        "username": random.choice(USERS),                      # correct field name
        "device_id": random.choice(DEVICES),                   # correct field name
        "login_hour": random.randint(0, 23) if suspicious else random.randint(8, 18),
        "tgt_requests": random.randint(10, 25) if suspicious else random.randint(1, 8),
        "service_ticket_requests": random.randint(15, 40) if suspicious else random.randint(1, 10),
        "preauth_failures": random.randint(5, 12) if suspicious else random.randint(0, 2),
        "data_transfer_mb": random.uniform(500, 1200) if suspicious else random.uniform(10, 200),
    }


# ── Main Loop ──────────────────────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("🔴 AI-Kerberos-SOC — Live Event Generator v2.0")
    print(f"   Endpoint : {args.url}")
    print(f"   Interval : {args.interval}s")
    print(f"   Count    : {'∞' if args.count == 0 else args.count}")
    print("   Press Ctrl+C to stop.")
    print("=" * 60)
    print()

    sent = 0
    errors = 0

    try:
        while True:
            event = generate_event()

            try:
                response = requests.post(args.url, json=event, timeout=8)

                if response.status_code == 200:
                    data = response.json()
                    risk  = data.get("final_risk_level", "?")
                    score = data.get("final_risk_score", "?")
                    user  = data.get("username", event["username"])
                    eid   = data.get("event_id", "?")
                    alert = "🔔 ALERT" if data.get("alert_created") else ""
                    print(
                        f"[{time.strftime('%H:%M:%S')}] "
                        f"Event #{eid} | {user}@{event['device_id']} | "
                        f"Type {event['event_type']} | Risk: {risk} ({score}) {alert}"
                    )
                    sent += 1

                else:
                    errors += 1
                    try:
                        detail = response.json().get("detail", response.text[:120])
                    except Exception:
                        detail = response.text[:120]
                    print(
                        f"[{time.strftime('%H:%M:%S')}] "
                        f"❌ HTTP {response.status_code}: {detail}"
                    )

            except requests.exceptions.ConnectionError:
                errors += 1
                print(
                    f"[{time.strftime('%H:%M:%S')}] "
                    f"❌ Connection refused — is the backend running at {args.url}?"
                )
            except requests.exceptions.Timeout:
                errors += 1
                print(f"[{time.strftime('%H:%M:%S')}] ❌ Request timed out.")
            except Exception as e:
                errors += 1
                print(f"[{time.strftime('%H:%M:%S')}] ❌ Error: {e}")

            if args.count > 0 and sent >= args.count:
                break

            time.sleep(args.interval)

    except KeyboardInterrupt:
        print()

    print("=" * 60)
    print(f"✅ Generator stopped. Sent: {sent}  Errors: {errors}")
    print("=" * 60)


if __name__ == "__main__":
    main()