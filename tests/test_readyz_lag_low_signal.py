import time
from apps.api.observability import metrics_registry
from packages.detection.engine import DecisionEngine

def test_stale_delivery_lag_expires():
    metrics_registry.reset_shared()
    metrics_registry.record_ws_event(delivery_lag_ms=60000)
    snap = metrics_registry.build_operational_snapshot(db=None, ws_status={})
    assert snap["components"]["realtime"]["delivery_lag_seconds"] >= 15
    metrics_registry._ws_last_delivery_lag_at = time.monotonic() - 1000
    snap = metrics_registry.build_operational_snapshot(db=None, ws_status={})
    assert snap["components"]["realtime"]["delivery_lag_seconds"] == 0

def test_low_signal_preserves_rule_risk():
    session = {"session_id":"x","mouse_events":[{"x":0,"y":0,"t":0},{"x":100,"y":0,"t":10}],"keyboard_events":[],"click_events":[],"scroll_events":[],"task_actions":[]}
    feats = {"path_length":100,"webdriver_flag":0.0,"straightness":0.999,"mouse_event_count":2}
    v = DecisionEngine().evaluate_session("x","general",session,feats)
    assert v["final_verdict"] == "UNCERTAIN"
    assert v["risk_score"] == min(30.0, v["l1_rule_score"])
