"""
Canonical Real-Trace Corpus & Provenance Manager for SentinelTrace.

Stores real browser traces (Playwright, Selenium, undetected-chromedriver,
browser-use, Stagehand, Claude Computer Use, and consented human participants)
with certain provenance metadata under data/real/.

Directory layout:
  data/real/raw/                                 (raw captured session JSONs)
  data/real/dev/{human,traditional_automation,agentic_ai}/
  data/real/test/{human,traditional_automation,agentic_ai}/
  data/real/test/FROZEN_MANIFEST.json            (optional SHA-256 lock)
"""

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.detection.dataset_splits import (
    FROZEN_MANIFEST_NAME,
    REAL_DEV_DIR,
    REAL_DIR,
    REAL_TEST_DIR,
    assert_not_frozen_test,
    freeze_test_directory,
    load_traces_from_dir,
    normalize_class_label,
    split_traces_by_visitor_stratified,
    verify_frozen_manifest,
)

REAL_RAW_DIR = REAL_DIR / "raw"


def build_real_trace_record(
    session_payload: Dict[str, Any],
    ground_truth_label: str,
    subtype: str,
    data_source: str,
    collector_metadata: Optional[Dict[str, Any]] = None,
    verdict_at_capture: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Wraps a captured live session payload with certain ground-truth & provenance metadata."""
    lbl = normalize_class_label(ground_truth_label)
    if lbl not in ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"):
        raise ValueError(f"Invalid ground_truth_label: {ground_truth_label!r}")

    record = dict(session_payload)
    record["ground_truth_label"] = lbl
    record["subtype"] = subtype
    record["data_source"] = data_source
    record["is_synthetic"] = False
    record["collector_metadata"] = collector_metadata or {}
    if verdict_at_capture is not None:
        record["engine_verdict_at_capture"] = verdict_at_capture
    return record


def save_raw_real_trace(record: Dict[str, Any], raw_dir: Path = REAL_RAW_DIR) -> Path:
    """Persists a raw captured real trace to data/real/raw/<session_id>.json."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    sid = str(record.get("session_id") or "unknown_session")
    safe_sid = "".join(c if c.isalnum() or c in "_-." else "_" for c in sid)
    out_path = raw_dir / f"{safe_sid}.json"
    with open(out_path, "w", encoding="utf-8") as fp:
        json.dump(record, fp, indent=2)
    return out_path


def _write_real_split_dir(split_dir: Path, traces: List[Dict[str, Any]], split_name: str) -> None:
    if split_name == "test" and (split_dir / FROZEN_MANIFEST_NAME).exists():
        assert_not_frozen_test(split_dir, action="overwrite")
    split_dir.mkdir(parents=True, exist_ok=True)
    for cls_dir_name in ("human", "traditional_automation", "agentic_ai"):
        d = split_dir / cls_dir_name
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("*.json"):
            old.unlink()

    summary: Dict[str, Any] = {
        "split": split_name,
        "total_traces": len(traces),
        "classes": {},
    }
    for idx, tr in enumerate(traces, start=1):
        lbl = normalize_class_label(tr.get("ground_truth_label"))
        st = str(tr.get("subtype") or "unknown")
        safe_st = "".join(c if c.isalnum() or c in "_-" else "_" for c in st)
        cls_dir = split_dir / lbl.lower()
        cls_dir.mkdir(parents=True, exist_ok=True)
        fname = f"real_{lbl.lower()}_{safe_st}_{idx:03d}.json"
        with open(cls_dir / fname, "w", encoding="utf-8") as fp:
            json.dump(tr, fp, indent=2)
        c_entry = summary["classes"].setdefault(lbl, {"count": 0, "subtypes": set()})
        c_entry["count"] += 1
        c_entry["subtypes"].add(st)

    for c_entry in summary["classes"].values():
        c_entry["subtypes"] = sorted(c_entry["subtypes"])

    with open(split_dir / "metadata.json", "w", encoding="utf-8") as fp:
        json.dump(summary, fp, indent=2)


def split_raw_real_traces(
    raw_dir: Path = REAL_RAW_DIR,
    dev_ratio: float = 0.5,
    seed: int = 202611,
    freeze_test: bool = False,
) -> Dict[str, Any]:
    """
    Splits data/real/raw/ into visitor-grouped data/real/dev/ and data/real/test/.
    If data/real/test/ is already frozen, only new traces whose visitor_id is not
    in frozen test are added to data/real/dev/ so the frozen real test set stays untouched.
    """
    raw_traces: List[Dict[str, Any]] = []
    if raw_dir.exists():
        for f in sorted(raw_dir.glob("*.json")):
            with open(f, "r", encoding="utf-8") as fp:
                raw_traces.append(json.load(fp))

    if not raw_traces:
        return {"total": 0, "dev": 0, "test": 0, "frozen": False}

    if (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
        verify_frozen_manifest(REAL_TEST_DIR)
        existing_test = load_traces_from_dir(REAL_TEST_DIR)
        test_sids = {t["session_id"] for t in existing_test}
        test_vids = {str(t.get("visitor_id") or t["session_id"]) for t in existing_test}
        new_dev = [
            t for t in raw_traces
            if t["session_id"] not in test_sids
            and str(t.get("visitor_id") or t["session_id"]) not in test_vids
        ]
        _write_real_split_dir(REAL_DEV_DIR, new_dev, "dev")
        return {
            "total": len(raw_traces),
            "dev": len(new_dev),
            "test": len(existing_test),
            "frozen": True,
        }

    dev_traces, test_traces = split_traces_by_visitor_stratified(
        raw_traces, dev_ratio=dev_ratio, seed=seed
    )
    _write_real_split_dir(REAL_DEV_DIR, dev_traces, "dev")
    _write_real_split_dir(REAL_TEST_DIR, test_traces, "test")
    if freeze_test and test_traces:
        freeze_test_directory(REAL_TEST_DIR)
        verify_frozen_manifest(REAL_TEST_DIR)

    return {
        "total": len(raw_traces),
        "dev": len(dev_traces),
        "test": len(test_traces),
        "frozen": bool(freeze_test and test_traces),
        "dev_classes": dict(Counter(normalize_class_label(t.get("ground_truth_label")) for t in dev_traces)),
        "test_classes": dict(Counter(normalize_class_label(t.get("ground_truth_label")) for t in test_traces)),
    }
