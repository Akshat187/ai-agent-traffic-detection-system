"""
Shared Honey-Site Task Definitions, Telemetry Capture & Trace Export Helpers
for Real Bot, Agent, and Human Collectors.
"""

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

BASE_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.collectors.trace_store import build_real_trace_record, save_raw_real_trace

HONEY_TASKS: Dict[str, Dict[str, Any]] = {
    "shopping": {
        "path": "/visitor/shop",
        "search_query": "Earbuds",
        "filter_cat": "tech",
        "product_name": "Wireless Earbuds Pro",
        "agent_goal": (
            "Go to {base_url}/visitor/shop. If a consent banner appears, click 'Accept & Continue'. "
            "Filter or search for 'Earbuds', add 'Wireless Earbuds Pro' to the cart, open the Cart drawer, "
            "and click Checkout (accepting any confirmation alert)."
        ),
    },
    "travel": {
        "path": "/visitor/travel",
        "from_city": "DEL",
        "to_city": "BOM",
        "cabin": "business",
        "passengers": "2",
        "agent_goal": (
            "Go to {base_url}/visitor/travel. If a consent banner appears, click 'Accept & Continue'. "
            "Select origin DEL and destination BOM, choose Business cabin and 2 Adults, click Search Flights, "
            "click Book on the first flight result, and click Done on the booking confirmation modal."
        ),
    },
    "forum": {
        "path": "/visitor/forum",
        "topic": "travel",
        "reply_text": "Planning a winter trip in December — thanks for the helpful itinerary recommendations.",
        "agent_goal": (
            "Go to {base_url}/visitor/forum. If a consent banner appears, click 'Accept & Continue'. "
            "Filter threads by Travel, upvote one thread, write a brief travel reply in the post box, "
            "and click Post."
        ),
    },
}


def fetch_and_save_captured_trace(
    base_url: str,
    session_id: str,
    ground_truth_label: str,
    subtype: str,
    data_source: str,
    collector_metadata: Dict[str, Any],
    tag_db: bool = True,
) -> Optional[Path]:
    """
    Fetches the exact recorded session telemetry & verdict from the running SentinelTrace
    API, optionally tags verified ground truth in DB, and saves the canonical real trace
    to data/real/raw/.
    """
    import httpx

    api_base = base_url.rstrip("/")
    admin_key = os.getenv("ADMIN_API_KEY", "").strip()
    auth_headers = {"X-Admin-Key": admin_key} if admin_key else {}
    with httpx.Client(timeout=15.0, headers=auth_headers) as client:
        resp = None
        for attempt in range(5):
            resp = client.get(f"{api_base}/api/v1/sessions/{session_id}")
            if resp.status_code == 200:
                break
            if resp.status_code == 404 and attempt < 4:
                time.sleep(0.6)
                continue
            break
        if resp is None or resp.status_code != 200:
            code = resp.status_code if resp is not None else "NO_RESPONSE"
            print(f"[WARN] Could not fetch session {session_id}: HTTP {code}")
            return None
        detail = resp.json()

        if tag_db:
            client.post(
                f"{api_base}/api/v1/sessions/{session_id}/feedback",
                json={
                    "analyst_label": ground_truth_label,
                    "is_correct": (detail["session"].get("predicted_label") == ground_truth_label),
                    "notes": f"certain_runner_label|source={data_source}|subtype={subtype}",
                },
            )

    sess = detail["session"]
    telem = detail["telemetry"]
    verdict = detail["verdict"]
    start_ms = float(sess.get("start_time") or time.time() * 1000)
    dur_ms = float(sess.get("duration_ms") or 0.0)

    payload = {
        "session_id": session_id,
        "site_id": sess.get("site_id"),
        "visitor_id": sess.get("visitor_id") or session_id,
        "task": sess.get("task") or "general",
        "start_time": start_ms,
        "end_time": start_ms + dur_ms,
        "duration_ms": dur_ms,
        "active_duration_ms": sess.get("active_duration_ms"),
        "browser_signals": telem.get("browser_signals", {}),
        "mouse_events": telem.get("mouse_events", []),
        "keyboard_events": telem.get("keyboard_events", []),
        "scroll_events": telem.get("scroll_events", []),
        "click_events": telem.get("click_events", []),
        "task_actions": telem.get("task_actions", []),
    }

    record = build_real_trace_record(
        session_payload=payload,
        ground_truth_label=ground_truth_label,
        subtype=subtype,
        data_source=data_source,
        collector_metadata=collector_metadata,
        verdict_at_capture={
            "predicted_label": sess.get("predicted_label"),
            "confidence": sess.get("confidence"),
            "risk_score": sess.get("risk_score"),
            "l1_flags": verdict.get("l1_flags", []),
            "l2_ml_pred": verdict.get("l2_ml_pred"),
            "model_version": verdict.get("model_version"),
        },
    )
    return save_raw_real_trace(record)
