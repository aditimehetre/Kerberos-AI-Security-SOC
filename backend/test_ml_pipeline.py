"""Quick smoke-test for ml_pipeline.py — run from project root."""
import sys
sys.path.insert(0, ".")

from backend.ml_pipeline import MLPipeline, get_pipeline

print("=" * 60)
print("ML PIPELINE SMOKE TEST")
print("=" * 60)

pipeline = get_pipeline()
print(f"\nModels loaded : {pipeline.models_loaded}")
print(f"Load error    : {pipeline.load_error}")
print(f"IF norm source: {pipeline._if_norm_source}")

if pipeline.models_loaded:
    print(f"RF estimators : {pipeline.rf_model.n_estimators}")
    print(f"RF features   : {pipeline.rf_model.n_features_in_}")

print("\n--- Test 1: Normal event (low risk expected) ---")
raw_normal = {
    "event_type": 4768,
    "login_hour": 10,
    "tgt_requests": 2,
    "service_ticket_requests": 3,
    "preauth_failures": 0,
    "data_transfer_mb": 50,
}
features = pipeline.compute_features(raw_normal)
print("Features:", {k: v for k, v in features.items() if k in [
    "auth_intensity", "ticket_ratio", "unusual_login", "behavioral_risk_indicator"
]})
rule = pipeline.rule_based_score(features)
print(f"Rule score: {rule['rule_risk_score']} ({rule['risk_level']})")
if pipeline.models_loaded:
    infer = pipeline.run_inference(features)
    print(f"RF prob    : {infer['rf_probability']}")
    print(f"IF norm    : {infer['if_anomaly_score']}")
    print(f"Hybrid     : {infer['hybrid_risk_score']}")

print("\n--- Test 2: Suspicious event (high risk expected) ---")
raw_suspicious = {
    "event_type": 4771,
    "login_hour": 3,
    "tgt_requests": 12,
    "service_ticket_requests": 18,
    "preauth_failures": 7,
    "data_transfer_mb": 900,
}
features2 = pipeline.compute_features(raw_suspicious)
print("Features:", {k: v for k, v in features2.items() if k in [
    "auth_intensity", "ticket_ratio", "unusual_login", "behavioral_risk_indicator"
]})
rule2 = pipeline.rule_based_score(features2)
print(f"Rule score: {rule2['rule_risk_score']} ({rule2['risk_level']})")
print(f"Reasons   : {rule2['reasons']}")
if pipeline.models_loaded:
    infer2 = pipeline.run_inference(features2)
    print(f"RF prob    : {infer2['rf_probability']}")
    print(f"IF norm    : {infer2['if_anomaly_score']}")
    print(f"IF anomaly : {infer2['if_is_anomaly']}")
    print(f"Hybrid     : {infer2['hybrid_risk_score']}")

    explain = pipeline.explain_event(features2, infer2)
    print("\nRisk components:")
    for k, v in explain['risk_components'].items():
        print(f"  {k}: {v['value']} / {v['max']}  [{v['source']}]")
    print(f"Final: {explain['final_risk_score']}")

print("\n--- Test 3: Invalid / missing values ---")
raw_invalid = {
    "event_type": None,
    "login_hour": "bad",
    "tgt_requests": -5,
}
features3 = pipeline.compute_features(raw_invalid)
print("Features (clamped/defaulted):", features3)
rule3 = pipeline.rule_based_score(features3)
print(f"Rule score: {rule3['rule_risk_score']} ({rule3['risk_level']})")

print("\n--- Model Info ---")
info = pipeline.model_info()
print(f"Training data: {info['training_data']}")
print(f"Hybrid formula: {info['hybrid_formula']}")
if info['global_feature_importance']:
    print("Top 3 SHAP features:")
    for f in info['global_feature_importance'][:3]:
        print(f"  {f['feature']}: {f['importance']}")

print("\nSMOKE TEST COMPLETE")
