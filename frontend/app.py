import streamlit as st
import time
import pandas as pd
import urllib.request
import json
import plotly.express as px

# ==========================================
# PAGE CONFIG
# ==========================================

st.set_page_config(
    page_title="Kerberos AI SOC",
    page_icon="🛡️",
    layout="wide"
)

API_URL = "http://127.0.0.1:8000"


# ==========================================
# API FUNCTION
# ==========================================

def get_api_data(endpoint):

    try:
        url = API_URL + endpoint

        with urllib.request.urlopen(url, timeout=5) as response:
            data = response.read()

        return json.loads(data)

    except Exception as e:
        st.error(f"Backend connection failed: {e}")
        return None

# ==========================================
# HEADER
# ==========================================

st.title("🛡️ KERBEROS AI SECURITY SOC")

st.caption(
    "AI-Driven Authentication • Account Compromise • "
    "Data Exfiltration Detection"
)

st.divider()


# ==========================================
# BACKEND STATUS
# ==========================================

health = get_api_data("/health")

if health:
    st.success("🟢 SYSTEM ONLINE — FASTAPI BACKEND CONNECTED")
else:
    st.error("🔴 BACKEND OFFLINE")


# ==========================================
# SECURITY STATISTICS
# ==========================================

stats = get_api_data("/statistics")

if stats:

    st.subheader("📊 SECURITY COMMAND CENTER")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "🔐 Security Events",
            stats["total_events"]
        )

    with col2:
        st.metric(
            "🚨 Total Alerts",
            stats["total_alerts"]
        )

    with col3:
        st.metric(
            "🔴 Critical Threats",
            stats["critical_alerts"]
        )

    with col4:
        st.metric(
            "🟠 High Risk Threats",
            stats["high_alerts"]
        )


st.divider()


# ==========================================
# ALERT DATA
# ==========================================

alerts = get_api_data("/alerts")

if alerts:
    alerts_df = pd.DataFrame(alerts)
else:
    alerts_df = pd.DataFrame()


# ==========================================
# RISK DISTRIBUTION
# ==========================================

st.subheader("🎯 THREAT RISK DISTRIBUTION")

if not alerts_df.empty and "risk_level" in alerts_df.columns:

    risk_counts = (
        alerts_df["risk_level"]
        .value_counts()
        .reset_index()
    )

    risk_counts.columns = ["Risk Level", "Count"]

    fig = px.bar(
        risk_counts,
        x="Risk Level",
        y="Count",
        title="Security Alert Risk Distribution"
    )

    fig.update_layout(
        height=400,
        showlegend=False
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

else:
    st.info("No risk distribution data available.")


st.divider()


# ==========================================
# ACTIVE SECURITY ALERTS
# ==========================================

st.subheader("🚨 ACTIVE SECURITY ALERTS")

if not alerts_df.empty:

    st.dataframe(
        alerts_df.head(20),
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No active security alerts.")


st.divider()


# ==========================================
# SECURITY EVENTS
# ==========================================

events = get_api_data("/events")

if events:
    events_df = pd.DataFrame(events)
else:
    events_df = pd.DataFrame()


st.subheader("🔍 TOP THREAT EVENTS")

if not events_df.empty:

    st.dataframe(
        events_df.head(10),
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No security events available.")


st.divider()


# ==========================================
# AI DETECTION INTELLIGENCE
# ==========================================

st.subheader("🤖 AI DETECTION INTELLIGENCE")

col1, col2, col3 = st.columns(3)

with col1:

    st.info(
        "🔐 **Kerberos Monitoring**\n\n"
        "Monitors TGT requests, service-ticket activity "
        "and authentication failures."
    )

with col2:

    st.info(
        "🧠 **AI Anomaly Detection**\n\n"
        "Isolation Forest and Random Forest models "
        "identify suspicious authentication behavior."
    )

with col3:

    st.info(
        "⚠️ **Risk Correlation**\n\n"
        "Combines authentication behavior, failures "
        "and data-transfer indicators."
    )


st.divider()


# ==========================================
# FOOTER
# ==========================================

st.caption(
    "Kerberos AI SOC • Defensive Cybersecurity Monitoring Prototype"
)