"""
ML Pipeline module for AI-Kerberos-SOC.

Loads trained Random Forest and Isolation Forest models and provides:
  - Feature engineering adapter (raw 7-field event -> 15-feature vector)
  - Inference: RF probability, IF anomaly score, hybrid risk score
  - Rule-based risk scoring (separate, clearly labeled)
  - Per-event explanation (feature contribution breakdown)

Feature engineering matches EXACTLY the logic in notebooks/day6_feature_engineering.py.
Hybrid score formula matches notebooks/day9_hybrid_detection.py.
Risk component breakdown matches notebooks/day11_risk_scoring.py.

NOTE ON MODEL PERFORMANCE:
  Models were evaluated on a SYNTHETIC Kerberos-style dataset.
  Perfect scores on synthetic data do not imply real-world accuracy.
  RF and IF outputs are indicators, not guaranteed attack probabilities.

NOTE ON IF NORMALIZATION:
  The training data min/max anomaly scores are estimated at startup from the
  feature-engineered CSV (if available). If the CSV is absent, a fallback
  sigmoid-based normalization is used and is clearly flagged.
"""

import os
import math
import joblib
import numpy as np
import pandas as pd

# Absolute path to project root (two levels up from this file in backend/)
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---- Exact feature order as used during training (day7 / day9) ----
FEATURE_COLUMNS = [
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
    "behavioral_risk_indicator",
]

MODEL_PATHS = {
    "random_forest": os.path.join(_PROJECT_ROOT, "models", "random_forest_kerberos.pkl"),
    "isolation_forest": os.path.join(_PROJECT_ROOT, "models", "isolation_forest_kerberos.pkl"),
}

FEATURE_ENGINEERED_CSV = os.path.join(_PROJECT_ROOT, "data", "processed", "kerberos_feature_engineered.csv")

# Human-readable feature labels for the UI
FEATURE_LABELS = {
    "event_type": "Event Type (4768/4769/4771)",
    "login_hour": "Login Hour",
    "tgt_requests": "TGT Requests",
    "service_ticket_requests": "Service Ticket Requests",
    "preauth_failures": "Pre-Auth Failures",
    "data_transfer_mb": "Data Transfer (MB)",
    "auth_intensity": "Auth Intensity (TGT + ST)",
    "ticket_ratio": "Ticket Ratio (ST/TGT)",
    "failure_rate": "Failure Rate",
    "unusual_login": "Unusual Login Hour",
    "high_ticket_activity": "High Ticket Activity",
    "high_failure_activity": "High Failure Activity",
    "large_data_transfer": "Large Data Transfer",
    "high_auth_activity": "High Auth Activity",
    "behavioral_risk_indicator": "Behavioral Risk Score",
}


class MLPipeline:
    """
    Singleton ML pipeline.  Loads models once at startup.
    All inference methods are safe to call with missing/invalid values.
    """

    def __init__(self):
        self.rf_model = None
        self.if_model = None
        self.models_loaded = False
        self.load_error = None

        # IF normalization stats (from training distribution)
        self._if_score_min = None
        self._if_score_max = None
        self._if_norm_source = "none"

        self._load_models()
        self._compute_if_normalization_stats()

    # ------------------------------------------------------------------
    # MODEL LOADING
    # ------------------------------------------------------------------

    def _load_models(self):
        errors = []
        for name, path in MODEL_PATHS.items():
            if not os.path.exists(path):
                errors.append(f"Model file not found: {path}")

        if errors:
            self.load_error = "; ".join(errors)
            return

        try:
            self.rf_model = joblib.load(MODEL_PATHS["random_forest"])
            self.if_model = joblib.load(MODEL_PATHS["isolation_forest"])
            self.models_loaded = True
        except Exception as e:
            self.load_error = f"Model load failed: {e}"

    def _compute_if_normalization_stats(self):
        """
        Compute min/max of IF anomaly scores on the training feature data
        so that live-event scores can be normalized consistently.
        Falls back to sigmoid normalization if CSV is unavailable.
        """
        if not self.models_loaded:
            return

        if not os.path.exists(FEATURE_ENGINEERED_CSV):
            self._if_norm_source = "sigmoid_fallback"
            return

        try:
            df = pd.read_csv(FEATURE_ENGINEERED_CSV)
            X = df[FEATURE_COLUMNS].values
            raw_scores = -self.if_model.score_samples(X)
            self._if_score_min = float(raw_scores.min())
            self._if_score_max = float(raw_scores.max())
            self._if_norm_source = "training_data"
        except Exception:
            self._if_norm_source = "sigmoid_fallback"

    # ------------------------------------------------------------------
    # FEATURE ENGINEERING  (matches day6_feature_engineering.py exactly)
    # ------------------------------------------------------------------

    @staticmethod
    def compute_features(raw: dict) -> dict:
        """
        Convert a raw 7-field event payload into a 15-feature vector.

        Raw fields accepted:
            event_type, login_hour, tgt_requests,
            service_ticket_requests, preauth_failures, data_transfer_mb

        Derived features (matching day6 logic):
            auth_intensity, ticket_ratio, failure_rate,
            unusual_login, high_ticket_activity, high_failure_activity,
            large_data_transfer, high_auth_activity, behavioral_risk_indicator
        """
        def safe_int(v, default=0):
            try:
                return max(0, int(v))
            except (TypeError, ValueError):
                return default

        def safe_float(v, default=0.0):
            try:
                f = float(v)
                return 0.0 if (math.isnan(f) or math.isinf(f)) else max(0.0, f)
            except (TypeError, ValueError):
                return default

        event_type = safe_int(raw.get("event_type", 4768))
        login_hour = safe_int(raw.get("login_hour", 12))
        tgt_requests = safe_int(raw.get("tgt_requests", 0))
        service_ticket_requests = safe_int(raw.get("service_ticket_requests", 0))
        preauth_failures = safe_int(raw.get("preauth_failures", 0))
        data_transfer_mb = safe_float(raw.get("data_transfer_mb", 0))

        # --- Derived features (exact formulas from day6) ---
        auth_intensity = tgt_requests + service_ticket_requests
        ticket_ratio = service_ticket_requests / (tgt_requests + 1)
        failure_rate = preauth_failures / (auth_intensity + 1)

        # Unusual login: outside 8AM-6PM (same threshold as day6)
        unusual_login = 1 if (login_hour < 8 or login_hour > 18) else 0

        high_ticket_activity = 1 if service_ticket_requests > 15 else 0
        high_failure_activity = 1 if preauth_failures > 5 else 0
        large_data_transfer = 1 if data_transfer_mb > 400 else 0
        high_auth_activity = 1 if auth_intensity > 20 else 0

        # Behavioral risk indicator: sum of binary flags (max = 5)
        behavioral_risk_indicator = (
            unusual_login
            + high_ticket_activity
            + high_failure_activity
            + large_data_transfer
            + high_auth_activity
        )

        return {
            "event_type": event_type,
            "login_hour": login_hour,
            "tgt_requests": tgt_requests,
            "service_ticket_requests": service_ticket_requests,
            "preauth_failures": preauth_failures,
            "data_transfer_mb": data_transfer_mb,
            "auth_intensity": auth_intensity,
            "ticket_ratio": round(ticket_ratio, 6),
            "failure_rate": round(failure_rate, 6),
            "unusual_login": unusual_login,
            "high_ticket_activity": high_ticket_activity,
            "high_failure_activity": high_failure_activity,
            "large_data_transfer": large_data_transfer,
            "high_auth_activity": high_auth_activity,
            "behavioral_risk_indicator": behavioral_risk_indicator,
        }

    def _feature_vector(self, features: dict):
        """Return DataFrame with named columns (avoids sklearn feature-name warnings)."""
        return pd.DataFrame([[features[col] for col in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)

    # ------------------------------------------------------------------
    # INFERENCE
    # ------------------------------------------------------------------

    def run_inference(self, features: dict) -> dict:
        """
        Run both models on a feature dict.  Returns a dict with:
            rf_probability       – P(suspicious) per Random Forest   [0-1]
            if_raw_score         – raw IF anomaly score (higher = more anomalous)
            if_anomaly_score     – normalized IF score               [0-1]
            if_normalization     – how the IF score was normalized
            if_is_anomaly        – bool: IF flagged as anomaly
            behavioral_score     – behavioral_risk_indicator / 5     [0-1]
            hybrid_risk_score    – weighted combination               [0-100]
            hybrid_formula       – string documenting the formula

        Separation:
            RF and IF outputs are ML-based.
            behavioral_score is rule-based (from feature flags).
            hybrid_risk_score combines all three with documented weights.
        """
        if not self.models_loaded:
            return self._fallback_result()

        try:
            X = self._feature_vector(features)

            # Random Forest
            rf_proba = float(self.rf_model.predict_proba(X)[0, 1])
            rf_proba = max(0.0, min(1.0, rf_proba))

            # Isolation Forest
            if_raw = float(-self.if_model.score_samples(X)[0])
            if_label = int(self.if_model.predict(X)[0])  # -1 = anomaly, 1 = normal
            is_anomaly = if_label == -1

            # Normalize IF score
            if_norm = self._normalize_if_score(if_raw)

            # Behavioral score (rule-based) — max behavioral_risk_indicator is 5
            behavioral_score = features["behavioral_risk_indicator"] / 5.0

            # --- Hybrid score (day9 formula: RF*0.40 + IF*0.35 + Behavioral*0.25) ---
            hybrid_0_1 = (
                rf_proba * 0.40
                + if_norm * 0.35
                + behavioral_score * 0.25
            )
            hybrid_risk_score = round(min(hybrid_0_1 * 100, 100.0), 2)

            return {
                "ml_available": True,
                "rf_probability": round(rf_proba, 4),
                "if_raw_score": round(if_raw, 6),
                "if_anomaly_score": round(if_norm, 4),
                "if_normalization": self._if_norm_source,
                "if_is_anomaly": is_anomaly,
                "behavioral_score": round(behavioral_score, 4),
                "hybrid_risk_score": hybrid_risk_score,
                "hybrid_formula": (
                    "hybrid = RF_prob*0.40 + IF_norm*0.35 + behavioral_score*0.25"
                    " (score * 100 = 0-100 scale)"
                ),
            }

        except Exception as e:
            return {**self._fallback_result(), "ml_error": str(e)}

    def _normalize_if_score(self, raw: float) -> float:
        """Normalize raw IF anomaly score to [0, 1]."""
        if (
            self._if_norm_source == "training_data"
            and self._if_score_min is not None
            and self._if_score_max is not None
            and self._if_score_max > self._if_score_min
        ):
            norm = (raw - self._if_score_min) / (self._if_score_max - self._if_score_min)
            return max(0.0, min(1.0, norm))

        # Sigmoid fallback: maps typical IF score range to [0,1]
        # IF raw scores for clean data cluster ~0.1-0.3; anomalies go above 0.5
        return max(0.0, min(1.0, 1 / (1 + math.exp(-5 * (raw - 0.4)))))

    @staticmethod
    def _fallback_result() -> dict:
        return {
            "ml_available": False,
            "rf_probability": None,
            "if_raw_score": None,
            "if_anomaly_score": None,
            "if_normalization": "none",
            "if_is_anomaly": None,
            "behavioral_score": None,
            "hybrid_risk_score": None,
            "hybrid_formula": None,
        }

    # ------------------------------------------------------------------
    # RULE-BASED RISK SCORING  (matches backend/main.py original logic)
    # ------------------------------------------------------------------

    @staticmethod
    def rule_based_score(features: dict) -> dict:
        """
        Original rule-based risk scoring — clearly separate from ML outputs.
        Returns risk_score [0-100], risk_level, reasons list.
        """
        tgt = features.get("tgt_requests", 0)
        st = features.get("service_ticket_requests", 0)
        paf = features.get("preauth_failures", 0)
        dtmb = features.get("data_transfer_mb", 0)
        hour = features.get("login_hour", 12)
        bri = features.get("behavioral_risk_indicator", 0)

        score = 0
        reasons = []

        if tgt >= 10:
            score += 20
            reasons.append("High TGT request activity")

        if st >= 15:
            score += 20
            reasons.append("High service ticket activity")

        if paf >= 5:
            score += 25
            reasons.append("Multiple pre-authentication failures")

        if dtmb >= 700:
            score += 25
            reasons.append("Large outbound data transfer")

        if hour < 6 or hour > 22:
            score += 10
            reasons.append("Unusual login hour (outside 22:00-06:00)")

        if score >= 40:
            score += 10
            reasons.append("Suspicious behavioral pattern (composite)")

        score = min(score, 100)

        if score >= 80:
            level = "CRITICAL"
        elif score >= 60:
            level = "HIGH"
        elif score >= 30:
            level = "MEDIUM"
        else:
            level = "LOW"

        if not reasons:
            reasons.append("Normal authentication behavior")

        return {
            "rule_risk_score": score,
            "risk_level": level,
            "reasons": reasons,
        }

    # ------------------------------------------------------------------
    # RISK COMPONENT BREAKDOWN  (day11 formula for explanation UI)
    # ------------------------------------------------------------------

    def explain_event(self, features: dict, inference_result: dict) -> dict:
        """
        Return a labeled breakdown of what contributed to the final risk score.
        Clearly labels which contributions come from ML vs rule-based logic.
        """
        rf_prob = inference_result.get("rf_probability") or 0.0
        if_norm = inference_result.get("if_anomaly_score") or 0.0
        bscore = features.get("behavioral_risk_indicator", 0) / 5.0
        dtmb = features.get("data_transfer_mb", 0)
        paf = features.get("preauth_failures", 0)

        # day11 component breakdown
        auth_risk = round(rf_prob * 30, 2)
        anomaly_risk = round(if_norm * 25, 2)
        behavioral_risk = round(bscore * 20, 2)
        data_risk = round(min(dtmb / 1500, 1.0) * 15, 2)
        preauth_risk = round(min(paf / 15, 1.0) * 10, 2)

        components_sum = auth_risk + anomaly_risk + behavioral_risk + data_risk + preauth_risk
        final_risk = round(min(components_sum, 100.0), 2)

        # SHAP-style global feature importance (from pre-computed file)
        global_importance = _load_global_importance()

        return {
            "risk_components": {
                "authentication_risk": {
                    "value": auth_risk,
                    "max": 30,
                    "source": "ML — Random Forest probability",
                    "description": "RF P(suspicious) × 30",
                },
                "anomaly_risk": {
                    "value": anomaly_risk,
                    "max": 25,
                    "source": "ML — Isolation Forest",
                    "description": "Normalized IF anomaly score × 25",
                },
                "behavioral_risk": {
                    "value": behavioral_risk,
                    "max": 20,
                    "source": "Rule-based — behavioral flags",
                    "description": "Behavioral flag count / 5 × 20",
                },
                "data_transfer_risk": {
                    "value": data_risk,
                    "max": 15,
                    "source": "Rule-based — data volume",
                    "description": "data_transfer_mb / 1500 × 15 (capped)",
                },
                "preauth_risk": {
                    "value": preauth_risk,
                    "max": 10,
                    "source": "Rule-based — pre-auth failures",
                    "description": "preauth_failures / 15 × 10 (capped)",
                },
            },
            "component_total": round(components_sum, 2),
            "final_risk_score": final_risk,
            "global_feature_importance": global_importance,
            "disclaimer": (
                "Risk components from ML models are trained on synthetic Kerberos data. "
                "Outputs are security indicators, not guaranteed probabilities of real attacks."
            ),
        }

    # ------------------------------------------------------------------
    # MODEL METADATA
    # ------------------------------------------------------------------

    def model_info(self) -> dict:
        info = {
            "models_loaded": self.models_loaded,
            "load_error": self.load_error,
            "feature_columns": FEATURE_COLUMNS,
            "feature_labels": FEATURE_LABELS,
            "if_normalization_source": self._if_norm_source,
            "hybrid_formula": (
                "hybrid_score = RF_probability*0.40 + IF_norm_score*0.35 + behavioral_score*0.25; "
                "hybrid_risk_score = hybrid_score * 100"
            ),
            "training_data": "Synthetic Kerberos-style dataset (NOT real enterprise telemetry)",
            "disclaimer": (
                "Perfect model scores on the synthetic training set do not imply "
                "real-world accuracy. Use outputs as supplementary threat indicators."
            ),
            "global_feature_importance": _load_global_importance(),
        }
        if self.models_loaded:
            info["rf_n_estimators"] = self.rf_model.n_estimators
            info["rf_n_features"] = self.rf_model.n_features_in_
        return info


# ------------------------------------------------------------------
# HELPERS
# ------------------------------------------------------------------

def _load_global_importance() -> list:
    """Load pre-computed SHAP feature importance from CSV."""
    path = os.path.join(_PROJECT_ROOT, "data", "processed", "shap_feature_importance.csv")
    if not os.path.exists(path):
        return []
    try:
        df = pd.read_csv(path)
        df = df.dropna()
        df = df.sort_values("Mean_SHAP_Importance", ascending=False)
        result = []
        for _, row in df.iterrows():
            name = row["Feature"]
            result.append({
                "feature": name,
                "label": FEATURE_LABELS.get(name, name),
                "importance": round(float(row["Mean_SHAP_Importance"]), 6),
                "source": "SHAP TreeExplainer (global mean |SHAP|)",
            })
        return result
    except Exception:
        return []


# Module-level singleton — imported by main.py
_pipeline = None


def get_pipeline() -> MLPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = MLPipeline()
    return _pipeline
