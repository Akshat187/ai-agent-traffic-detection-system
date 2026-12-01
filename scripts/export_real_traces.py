"""
Export Verified Real Browser Sessions from DB into data/real/.

Exports non-synthetic sessions with certain ground-truth labels (either consented
real humans from /visitor/study or verified extension/SDK feedback, or launched
bots/agents) into data/real/raw/ and optionally splits visitor-grouped into
data/real/dev/ and data/real/test/.

Usage:
  python scripts/export_real_traces.py --split
  python scripts/export_real_traces.py --consent-only --split
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.collectors.trace_store import (
    build_real_trace_record,
    save_raw_real_trace,
    split_raw_real_traces,
)
from packages.core.ground_truth import REAL_TRAINING_ELIGIBLE_TRUST
import packages.database.db as db_module
from packages.database.models import SessionRecord
from packages.detection.dataset_splits import normalize_class_label


def export_verified_real_sessions(
    consent_only: bool = False,
    do_split: bool = True,
    freeze_test: bool = False,
) -> dict:
    db_module.init_db()
    db = db_module.SessionLocal()
    exported = 0
    counts = Counter()
    skipped = Counter()
    try:
        query = db.query(SessionRecord).filter(
            SessionRecord.is_synthetic.isnot(True),
            SessionRecord.ground_truth_label.isnot(None),
        )
        rows = query.all()
        for sess in rows:
            if not sess.telemetry:
                skipped["no_telemetry"] += 1
                continue
            if (sess.data_source or "").lower().startswith("synthetic"):
                skipped["synthetic_source"] += 1
                continue
            trust = getattr(sess, "label_trust", None) or "UNVERIFIED"
            if trust not in REAL_TRAINING_ELIGIBLE_TRUST:
                skipped[f"untrusted_{trust.lower()}"] += 1
                continue
            if getattr(sess, "data_quality", "standard") == "low_signal":
                skipped["low_signal"] += 1
                continue
            if consent_only:
                is_verified_study = (
                    sess.data_source == "real_human_consent"
                    and getattr(sess, "label_provenance", "") == "study_consent_verified"
                    and sess.consent_record is not None
                    and sess.consent_record.verification_status == "VERIFIED"
                )
                if not is_verified_study:
                    skipped["not_verified_consent"] += 1
                    continue
            lbl = normalize_class_label(sess.ground_truth_label)
            if lbl not in ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"):
                skipped["invalid_label"] += 1
                continue

            t = sess.telemetry
            payload = {
                "session_id": sess.session_id,
                "site_id": sess.site_id,
                "visitor_id": sess.visitor_id or sess.session_id,
                "task": sess.task or "general",
                "start_time": sess.start_time or 0.0,
                "end_time": sess.end_time or 0.0,
                "duration_ms": sess.duration_ms or 0.0,
                "active_duration_ms": sess.active_ms,
                "browser_signals": t.browser_signals or {},
                "mouse_events": t.mouse_events or [],
                "keyboard_events": t.keyboard_events or [],
                "scroll_events": t.scroll_events or [],
                "click_events": t.click_events or [],
                "task_actions": t.task_actions or [],
            }
            src = sess.data_source or "real"
            subtype = "human_consent" if src == "real_human_consent" else src
            rec = build_real_trace_record(
                session_payload=payload,
                ground_truth_label=lbl,
                subtype=subtype,
                data_source=src,
                collector_metadata={
                    "captured_via": "db_export",
                    "consent_recorded": bool(sess.consent_record is not None),
                    "label_trust": trust,
                    "label_provenance": getattr(sess, "label_provenance", "unlabeled"),
                    "label_confidence": float(getattr(sess, "label_confidence", 0.0) or 0.0),
                    "page_path": sess.page_path,
                },
                verdict_at_capture={
                    "predicted_label": sess.predicted_label,
                    "confidence": sess.confidence,
                    "risk_score": sess.risk_score,
                    "model_version": sess.model_version,
                },
            )
            save_raw_real_trace(rec)
            exported += 1
            counts[(lbl, subtype)] += 1
    finally:
        db.close()

    result = {
        "exported": exported,
        "counts": {f"{k[0]}:{k[1]}": v for k, v in counts.items()},
        "skipped": dict(skipped),
    }
    if do_split and exported > 0:
        result["split"] = split_raw_real_traces(freeze_test=freeze_test)
    print(f"Exported {exported} real verified traces from DB: {result}")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Export verified real sessions from DB into data/real/.")
    parser.add_argument("--consent-only", action="store_true", help="Only export explicit /visitor/study consented sessions.")
    parser.add_argument("--split", action="store_true", help="Split data/real/raw into visitor-grouped dev and test.")
    parser.add_argument("--freeze-test", action="store_true", help="Freeze data/real/test with SHA-256 manifest.")
    args = parser.parse_args()
    export_verified_real_sessions(
        consent_only=args.consent_only,
        do_split=args.split,
        freeze_test=args.freeze_test,
    )
