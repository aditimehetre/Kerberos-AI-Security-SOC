"""
AI-Kerberos-SOC  FastAPI Backend  v2.0

Endpoints:
  Legacy (Streamlit-compatible):  GET /health, GET /events, GET /alerts,
                                   GET /alerts/high-risk, GET /statistics,
                                   POST /live-event
  New API  (SPA frontend):        /api/*  — same logic, richer responses
  SPA serving:                    GET /  ->  frontend/index.html
                                   /static/* ->  frontend/ assets
"""
import math
import os
import uuid
import sqlite3
from datetime import datetime, timezone
from typing import Optional

import pandas as pd
from fastapi import FastAPI, HTTPException, Query, Path
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

# ---------------------------------------------------------------------------
# ML Pipeline (loaded once at startup)
# ---------------------------------------------------------------------------
try:
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from backend.ml_pipeline import get_pipeline
    _ml = get_pipeline()
    ML_AVAILABLE = _ml.models_loaded
except Exception as _ml_err:
    _ml = None
    ML_AVAILABLE = False
    _ml_err_msg = str(_ml_err)

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Kerberos AI SOC API",
    description=(
        "AI-Driven Kerberos Authentication, Account Compromise "
        "and Data Exfiltration Detection System — Backend v2.0"
    ),
    version="2.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "PUT", "OPTIONS"],
    allow_headers=["*"],
)

# Absolute paths anchored to the project root (parent of backend/)
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE = os.path.join(_PROJECT_ROOT, "database", "kerberos_soc.db")
FRONTEND_DIR = os.path.join(_PROJECT_ROOT, "frontend")

# ---------------------------------------------------------------------------
# Serve SPA
# ---------------------------------------------------------------------------
if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/", include_in_schema=False)
async def serve_spa():
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"message": "Kerberos AI SOC Backend v2.0 — place frontend/index.html to serve the dashboard"}


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def safe_val(v):
    """Replace NaN/inf with None for JSON serialization."""
    if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
        return None
    return v


def row_to_dict(row) -> dict:
    return {k: safe_val(v) for k, v in dict(row).items()}


def rows_to_list(rows) -> list:
    return [row_to_dict(r) for r in rows]


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Run DB migration at startup
# ---------------------------------------------------------------------------
@app.on_event("startup")
async def startup_event():
    try:
        from backend.db_migrate import run_migration
        run_migration()
    except Exception:
        pass  # Migration already applied or no-op


# ===========================================================================
# REQUEST MODELS
# ===========================================================================
class LiveEventPayload(BaseModel):
    event_type: int = 4768
    login_hour: int = 12
    tgt_requests: int = 0
    service_ticket_requests: int = 0
    preauth_failures: int = 0
    data_transfer_mb: float = 0.0
    username: str = "unknown"
    device_id: str = "unknown"

    @field_validator("event_type")
    @classmethod
    def valid_event_type(cls, v):
        if v not in (4768, 4769, 4771):
            raise ValueError("event_type must be 4768, 4769, or 4771")
        return v

    @field_validator("login_hour")
    @classmethod
    def valid_hour(cls, v):
        if not (0 <= v <= 23):
            raise ValueError("login_hour must be 0-23")
        return v

    @field_validator("tgt_requests", "service_ticket_requests", "preauth_failures")
    @classmethod
    def non_negative_int(cls, v):
        return max(0, v)

    @field_validator("data_transfer_mb")
    @classmethod
    def non_negative_float(cls, v):
        if math.isnan(v) or math.isinf(v):
            return 0.0
        return max(0.0, v)


class AlertStatusUpdate(BaseModel):
    status: str  # "acknowledged" or "closed"

    @field_validator("status")
    @classmethod
    def valid_status(cls, v):
        if v not in ("acknowledged", "closed", "open"):
            raise ValueError("status must be 'acknowledged', 'closed', or 'open'")
        return v


# ===========================================================================
# SHARED LOGIC
# ===========================================================================
def _process_live_event(payload: LiveEventPayload) -> dict:
    """
    Core logic for live event processing — used by both legacy and /api routes.

    1. Compute 15 features from raw payload (exact day6 formula).
    2. Run ML inference (RF + IF) if models are available.
    3. Run rule-based scoring (always available).
    4. Derive final risk score from ML hybrid if available, else rule-based.
    5. Persist event + alert to database.
    6. Return structured response.
    """
    raw = payload.model_dump()

    # Feature engineering
    if _ml is not None:
        features = _ml.compute_features(raw)
    else:
        # Minimal fallback if ml_pipeline import failed
        features = {
            "event_type": payload.event_type,
            "login_hour": payload.login_hour,
            "tgt_requests": payload.tgt_requests,
            "service_ticket_requests": payload.service_ticket_requests,
            "preauth_failures": payload.preauth_failures,
            "data_transfer_mb": payload.data_transfer_mb,
            "auth_intensity": payload.tgt_requests + payload.service_ticket_requests,
            "ticket_ratio": payload.service_ticket_requests / (payload.tgt_requests + 1),
            "failure_rate": 0.0,
            "unusual_login": 1 if (payload.login_hour < 8 or payload.login_hour > 18) else 0,
            "high_ticket_activity": 1 if payload.service_ticket_requests > 15 else 0,
            "high_failure_activity": 1 if payload.preauth_failures > 5 else 0,
            "large_data_transfer": 1 if payload.data_transfer_mb > 400 else 0,
            "high_auth_activity": 1 if (payload.tgt_requests + payload.service_ticket_requests) > 20 else 0,
            "behavioral_risk_indicator": sum([
                1 if (payload.login_hour < 8 or payload.login_hour > 18) else 0,
                1 if payload.service_ticket_requests > 15 else 0,
                1 if payload.preauth_failures > 5 else 0,
                1 if payload.data_transfer_mb > 400 else 0,
                1 if (payload.tgt_requests + payload.service_ticket_requests) > 20 else 0,
            ]),
        }

    # Rule-based scoring (always)
    if _ml is not None:
        rule_result = _ml.rule_based_score(features)
    else:
        rule_result = _rule_fallback(features)

    # ML inference
    infer_result = {}
    if _ml is not None and ML_AVAILABLE:
        infer_result = _ml.run_inference(features)

    # Final risk score: prefer hybrid ML score, fall back to rule-based
    if infer_result.get("hybrid_risk_score") is not None:
        final_risk_score = infer_result["hybrid_risk_score"]
    else:
        final_risk_score = float(rule_result["rule_risk_score"])

    # Risk level
    if final_risk_score >= 80:
        risk_level = "CRITICAL"
    elif final_risk_score >= 60:
        risk_level = "HIGH"
    elif final_risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    alert_status = "OPEN" if risk_level in ("CRITICAL", "HIGH") else "MONITORED"
    alert_reasons = "; ".join(rule_result["reasons"])
    ts = now_utc()

 # --- Database insert ---
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO security_events (
            event_type, login_hour, tgt_requests, service_ticket_requests,
            preauth_failures, data_transfer_mb, behavioral_risk_indicator,
            final_risk_score, final_risk_level, alert_status, alert_reasons,
            timestamp, username, device_id, is_live,
            rf_probability, if_anomaly_score
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload.event_type,
            payload.login_hour,
            payload.tgt_requests,
            payload.service_ticket_requests,
            payload.preauth_failures,
            payload.data_transfer_mb,
            features["behavioral_risk_indicator"],
            final_risk_score,
            risk_level,
            alert_status,
            alert_reasons,
            ts,
            payload.username,
            payload.device_id,
            1,
            infer_result.get("rf_probability"),
            infer_result.get("if_anomaly_score"),
        ),
    )

    # Assign the inserted row's ID to event_id
    event_id = cursor.lastrowid

    cursor.execute(
        "UPDATE security_events SET event_id = ? WHERE rowid = ?",
        (event_id, event_id),
    )

    # Create alert for HIGH / CRITICAL
    alert_id = None

    if risk_level in ("HIGH", "CRITICAL"):
        alert_id = str(uuid.uuid4())

        cursor.execute(
            """
            INSERT INTO alerts (
                alert_id, event_type, risk_score, risk_level,
                alert_status, alert_reasons, timestamp,
                username, device_id, acknowledged, closed
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)
            """,
            (
                alert_id,
                payload.event_type,
                final_risk_score,
                risk_level,
                alert_status,
                alert_reasons,
                ts,
                payload.username,
                payload.device_id,
            ),
        )

    conn.commit()
    conn.close()

    return {
        "status": "event_processed",
        "event_id": event_id,
        "event_type": payload.event_type,
        "username": payload.username,
        "device_id": payload.device_id,
        "timestamp": ts,
        "rule_risk_score": rule_result["rule_risk_score"],
        "rf_probability": infer_result.get("rf_probability"),
        "if_anomaly_score": infer_result.get("if_anomaly_score"),
        "if_is_anomaly": infer_result.get("if_is_anomaly"),
        "hybrid_risk_score": infer_result.get("hybrid_risk_score"),
        "final_risk_score": final_risk_score,
        "risk_level": risk_level,
        "alert_status": alert_status,
        "alert_created": alert_id is not None,
        "alert_id": alert_id,
        "reasons": rule_result["reasons"],
        "ml_available": ML_AVAILABLE,
        "behavioral_risk_indicator": features["behavioral_risk_indicator"],
        "features": features,
    }


def _rule_fallback(features: dict) -> dict:
    """Minimal rule scoring when ml_pipeline import fails."""
    score = 0
    reasons = []
    if features.get("tgt_requests", 0) >= 10:
        score += 20; reasons.append("High TGT request activity")
    if features.get("service_ticket_requests", 0) >= 15:
        score += 20; reasons.append("High service ticket activity")
    if features.get("preauth_failures", 0) >= 5:
        score += 25; reasons.append("Multiple pre-authentication failures")
    if features.get("data_transfer_mb", 0) >= 700:
        score += 25; reasons.append("Large outbound data transfer")
    if features.get("login_hour", 12) < 6 or features.get("login_hour", 12) > 22:
        score += 10; reasons.append("Unusual login hour")
    if score >= 40:
        score += 10; reasons.append("Suspicious behavioral pattern")
    score = min(score, 100)
    if not reasons:
        reasons.append("Normal authentication behavior")
    level = "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    return {"rule_risk_score": score, "risk_level": level, "reasons": reasons}


# ===========================================================================
# LEGACY ENDPOINTS  (preserved for Streamlit compatibility)
# ===========================================================================

@app.get("/health", tags=["Legacy"])
def health_legacy():
    conn = get_connection()
    conn.close()
    return {"status": "healthy", "database": "connected"}


@app.get("/events", tags=["Legacy"])
def get_events_legacy():
    conn = get_connection()
    df = pd.read_sql_query(
        "SELECT * FROM security_events ORDER BY final_risk_score DESC LIMIT 500",
        conn
    )
    conn.close()
    df = df.astype(object).where(pd.notna(df), None)
    return df.to_dict(orient="records")


@app.get("/alerts", tags=["Legacy"])
def get_alerts_legacy():
    conn = get_connection()
    df = pd.read_sql_query("SELECT * FROM alerts ORDER BY risk_score DESC LIMIT 500", conn)
    conn.close()
    return df.to_dict(orient="records")


@app.get("/alerts/high-risk", tags=["Legacy"])
def get_high_risk_legacy():
    conn = get_connection()
    df = pd.read_sql_query(
        "SELECT * FROM alerts WHERE risk_score >= 60 ORDER BY risk_score DESC", conn
    )
    conn.close()
    return df.to_dict(orient="records")


@app.get("/statistics", tags=["Legacy"])
def get_statistics_legacy():
    conn = get_connection()
    total_events = pd.read_sql_query("SELECT COUNT(*) AS c FROM security_events", conn).iloc[0]["c"]
    total_alerts = pd.read_sql_query("SELECT COUNT(*) AS c FROM alerts", conn).iloc[0]["c"]
    critical = pd.read_sql_query("SELECT COUNT(*) AS c FROM alerts WHERE risk_level='CRITICAL'", conn).iloc[0]["c"]
    high = pd.read_sql_query("SELECT COUNT(*) AS c FROM alerts WHERE risk_level='HIGH'", conn).iloc[0]["c"]
    conn.close()
    return {
        "total_events": int(total_events),
        "total_alerts": int(total_alerts),
        "critical_alerts": int(critical),
        "high_alerts": int(high),
    }


@app.post("/live-event", tags=["Legacy"])
def live_event_legacy(payload: LiveEventPayload):
    return _process_live_event(payload)


# ===========================================================================
# NEW API ENDPOINTS  /api/*
# ===========================================================================

# ── Health ──────────────────────────────────────────────────────────────────

@app.get("/api/health", tags=["API"])
def api_health():
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM security_events")
        event_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM alerts")
        alert_count = cursor.fetchone()[0]
        conn.close()
        db_ok = True
        db_msg = "connected"
    except Exception as e:
        db_ok = False
        db_msg = str(e)
        event_count = 0
        alert_count = 0

    return {
        "status": "healthy" if db_ok else "degraded",
        "api": "online",
        "database": db_msg,
        "database_ok": db_ok,
        "ml_models": "loaded" if ML_AVAILABLE else "unavailable",
        "ml_available": ML_AVAILABLE,
        "event_count": event_count,
        "alert_count": alert_count,
        "timestamp": now_utc(),
        "version": "2.0",
    }


# ── Statistics ───────────────────────────────────────────────────────────────

@app.get("/api/statistics", tags=["API"])
def api_statistics():
    conn = get_connection()
    try:
        # Overall counts
        def count(q):
            return int(pd.read_sql_query(q, conn).iloc[0]["c"])

        stats = {
            "total_events": count("SELECT COUNT(*) AS c FROM security_events"),
            "live_events": count("SELECT COUNT(*) AS c FROM security_events WHERE is_live=1"),
            "historical_events": count("SELECT COUNT(*) AS c FROM security_events WHERE is_live=0"),
            "total_alerts": count("SELECT COUNT(*) AS c FROM alerts"),
            "open_alerts": count("SELECT COUNT(*) AS c FROM alerts WHERE acknowledged=0 AND closed=0"),
            "acknowledged_alerts": count("SELECT COUNT(*) AS c FROM alerts WHERE acknowledged=1"),
            "closed_alerts": count("SELECT COUNT(*) AS c FROM alerts WHERE closed=1"),
            "critical_alerts": count("SELECT COUNT(*) AS c FROM alerts WHERE risk_level='CRITICAL'"),
            "high_alerts": count("SELECT COUNT(*) AS c FROM alerts WHERE risk_level='HIGH'"),
            "medium_events": count("SELECT COUNT(*) AS c FROM security_events WHERE final_risk_level='MEDIUM'"),
            "low_events": count("SELECT COUNT(*) AS c FROM security_events WHERE final_risk_level='LOW'"),
        }

        # Risk level distribution across events
        dist_df = pd.read_sql_query(
            "SELECT final_risk_level AS level, COUNT(*) AS count FROM security_events GROUP BY final_risk_level",
            conn
        )
        stats["risk_distribution"] = dist_df.to_dict(orient="records")

        # Event type distribution
        etype_df = pd.read_sql_query(
            "SELECT event_type, COUNT(*) AS count FROM security_events GROUP BY event_type",
            conn
        )
        stats["event_type_distribution"] = etype_df.to_dict(orient="records")

        # Alert risk level distribution
        alert_dist_df = pd.read_sql_query(
            "SELECT risk_level AS level, COUNT(*) AS count FROM alerts GROUP BY risk_level",
            conn
        )
        stats["alert_risk_distribution"] = alert_dist_df.to_dict(orient="records")

        stats["data_note"] = (
            "Historical data generated from synthetic Kerberos-style dataset. "
            "Live events are simulation only — not real enterprise telemetry."
        )
        stats["timestamp"] = now_utc()

        return stats

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


# ── Events ───────────────────────────────────────────────────────────────────

@app.get("/api/events", tags=["API"])
def api_get_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    risk_level: Optional[str] = Query(None),
    event_type: Optional[int] = Query(None),
    is_live: Optional[int] = Query(None),
    search: Optional[str] = Query(None),
    order_by: str = Query("final_risk_score"),
    order_dir: str = Query("desc"),
):
    allowed_order = {
        "final_risk_score", "event_id", "login_hour", "tgt_requests",
        "preauth_failures", "data_transfer_mb", "timestamp"
    }
    if order_by not in allowed_order:
        order_by = "final_risk_score"
    order_dir = "DESC" if order_dir.lower() == "desc" else "ASC"

    conditions = []
    params = []

    if risk_level:
        conditions.append("final_risk_level = ?")
        params.append(risk_level.upper())

    if event_type:
        conditions.append("event_type = ?")
        params.append(event_type)

    if is_live is not None:
        conditions.append("is_live = ?")
        params.append(is_live)

    if search:
        conditions.append("(username LIKE ? OR device_id LIKE ? OR alert_reasons LIKE ?)")
        like = f"%{search}%"
        params.extend([like, like, like])

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    conn = get_connection()
    try:
        total = pd.read_sql_query(
            f"SELECT COUNT(*) AS c FROM security_events {where}", conn, params=params
        ).iloc[0]["c"]

        offset = (page - 1) * page_size
        rows = conn.execute(
            f"SELECT * FROM security_events {where} ORDER BY {order_by} {order_dir} LIMIT ? OFFSET ?",
            params + [page_size, offset],
        ).fetchall()

        return {
            "total": int(total),
            "page": page,
            "page_size": page_size,
            "pages": math.ceil(int(total) / page_size),
            "events": rows_to_list(rows),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


@app.get("/api/events/recent", tags=["API"])
def api_recent_events(limit: int = Query(20, ge=1, le=100)):
    """Return the N most recently ingested events — used by the live stream poller."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM security_events ORDER BY event_id DESC LIMIT ?", (limit,)
        ).fetchall()
        return {"events": rows_to_list(rows), "timestamp": now_utc()}
    finally:
        conn.close()


@app.get("/api/events/{event_id}", tags=["API"])
def api_get_event(event_id: int = Path(...)):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM security_events WHERE event_id = ?", (event_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Event not found")
        event = row_to_dict(row)

        # Attach ML explanation if models are available and event has RF score
        if ML_AVAILABLE and _ml:
            infer = {
                "rf_probability": event.get("rf_probability"),
                "if_anomaly_score": event.get("if_anomaly_score"),
            }
            if infer["rf_probability"] is not None:
                explanation = _ml.explain_event(event, infer)
                event["explanation"] = explanation

        return event
    finally:
        conn.close()


# ── Alerts ───────────────────────────────────────────────────────────────────

@app.get("/api/alerts", tags=["API"])
def api_get_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    risk_level: Optional[str] = Query(None),
    status: Optional[str] = Query(None),  # open | acknowledged | closed
    search: Optional[str] = Query(None),
):
    conditions = []
    params = []

    if risk_level:
        conditions.append("risk_level = ?")
        params.append(risk_level.upper())

    if status == "open":
        conditions.append("acknowledged = 0 AND closed = 0")
    elif status == "acknowledged":
        conditions.append("acknowledged = 1 AND closed = 0")
    elif status == "closed":
        conditions.append("closed = 1")

    if search:
        conditions.append(
            "(alert_id LIKE ? OR username LIKE ? OR device_id LIKE ? OR alert_reasons LIKE ?)"
        )
        like = f"%{search}%"
        params.extend([like, like, like, like])

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    conn = get_connection()
    try:
        total = pd.read_sql_query(
            f"SELECT COUNT(*) AS c FROM alerts {where}", conn, params=params
        ).iloc[0]["c"]

        offset = (page - 1) * page_size
        rows = conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY risk_score DESC LIMIT ? OFFSET ?",
            params + [page_size, offset],
        ).fetchall()

        return {
            "total": int(total),
            "page": page,
            "page_size": page_size,
            "pages": math.ceil(int(total) / page_size),
            "alerts": rows_to_list(rows),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


@app.get("/api/alerts/{alert_id}", tags=["API"])
def api_get_alert(alert_id: str = Path(...)):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        return row_to_dict(row)
    finally:
        conn.close()


@app.put("/api/alerts/{alert_id}/status", tags=["API"])
def api_update_alert_status(alert_id: str = Path(...), body: AlertStatusUpdate = ...):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT alert_id FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")

        if body.status == "acknowledged":
            conn.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE alert_id = ?", (alert_id,)
            )
        elif body.status == "closed":
            conn.execute(
                "UPDATE alerts SET closed = 1, acknowledged = 1 WHERE alert_id = ?", (alert_id,)
            )
        elif body.status == "open":
            conn.execute(
                "UPDATE alerts SET closed = 0, acknowledged = 0 WHERE alert_id = ?", (alert_id,)
            )

        conn.commit()
        row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return {"updated": True, "alert": row_to_dict(row)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


# ── Live Event ────────────────────────────────────────────────────────────────

@app.post("/api/live-event", tags=["API"])
def api_live_event(payload: LiveEventPayload):
    try:
        return _process_live_event(payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ── Model Information ─────────────────────────────────────────────────────────

@app.get("/api/model-info", tags=["API"])
def api_model_info():
    if _ml is None:
        return {
            "ml_available": False,
            "error": "ML pipeline could not be loaded",
            "feature_columns": [],
        }
    info = _ml.model_info()
    info["ml_available"] = ML_AVAILABLE
    return info


# ── Explainability ────────────────────────────────────────────────────────────

@app.get("/api/explain/{event_id}", tags=["API"])
def api_explain_event(event_id: int = Path(...)):
    if not ML_AVAILABLE or _ml is None:
        raise HTTPException(
            status_code=503,
            detail="ML models not available. Explanation requires loaded models.",
        )

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM security_events WHERE event_id = ?", (event_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Event not found")

        event = row_to_dict(row)
        features = _ml.compute_features(event)
        infer = _ml.run_inference(features)
        explanation = _ml.explain_event(features, infer)

        return {
            "event_id": event_id,
            "event_summary": {
                "event_type": event.get("event_type"),
                "final_risk_level": event.get("final_risk_level"),
                "final_risk_score": event.get("final_risk_score"),
                "username": event.get("username"),
                "device_id": event.get("device_id"),
                "timestamp": event.get("timestamp"),
            },
            "features": features,
            "ml_inference": infer,
            "explanation": explanation,
        }
    finally:
        conn.close()