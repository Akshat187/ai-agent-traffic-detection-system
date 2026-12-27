from apps.api.observability import alert_manager, metrics_registry

def snap(fail=0, dropped=0):
    return {"components":{"database":{"status":"healthy"},"redis":{"configured":False},"realtime":{"spool_utilization_pct":0,"spool_write_healthy":True,"spool_dropped":dropped,"spool_overflow_count":0,"delivery_lag_seconds":0}},"http":{"recent_requests":0,"recent_5xx_rate_pct":0},"workers_stale":0,"workers_warning":0,"workers_active":1,"worker_processing_failures_total":fail}

def test_cumulative_alerts_resolve_when_no_new_failures():
    alert_manager.reset(clear_db=False)
    metrics_registry._cumulative_alert_seen.clear()
    metrics_registry.evaluate_operational_conditions(snap(1,1))
    assert alert_manager.get_summary()["active_total"]==0
    metrics_registry.evaluate_operational_conditions(snap(2,2))
    keys={a["alert_key"] for a in alert_manager.list_alerts(limit=20)}
    assert {"worker:processing_failure","spool:overflow"} <= keys
    metrics_registry.evaluate_operational_conditions(snap(2,2))
    active={a["alert_key"] for a in alert_manager.list_alerts(limit=20) if a["status"]=="active"}
    assert "worker:processing_failure" not in active
    assert "spool:overflow" not in active
