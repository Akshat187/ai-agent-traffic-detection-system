"""Dataset-quality validator for SentinelTrace disk splits (Phase 6).

Reports, per split: counts by class/subtype/task, provenance errors,
missing subtypes, invalid labels, schema anomalies, malformed/unreadable
trace files, and cross-split session/visitor/event overlap.

Exit behaviour (no silent OK):
- Any error -- empty/missing split, unreadable or malformed trace,
  invalid label, missing subtype, schema anomaly, provenance defect
  (either direction, unknown/ambiguous data_source, non-bool
  is_synthetic), or unexpected cross-split overlap -- exits 1, with or
  without --strict.
- The one expected overlap (frozen data/test was split out of the
  data/benchmarks pool, so benchmarks is not an independent holdout) is
  a warning: printed as ISSUES FOUND, exit 0 normally, exit 1 under
  --strict.
- "OK" is printed only when there are no errors and no warnings.

Frozen data/test raw files retain legacy labels; the versioned
data/test_provenance_overlay.json corrects effective provenance in
this validator and dataset loaders without modifying frozen files.
Synthetic splits still contain UA/platform and duration anomalies,
so this validator exits 1 on the current dataset.

Usage:
    python scripts/validate_dataset.py [--data-dir DIR] [--json] [--strict]
"""
import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.detection.dataset_splits import (
    apply_provenance_overlay,
    CLASS_DIRS,
    CLASSES,
    extract_subtype,
    load_provenance_overlay,
    normalize_class_label,
    provenance_errors,
)

DEFAULT_SPLITS = ["benchmarks", "dev", "test", "real/dev", "real/test"]
# Pairs where overlap is by construction: frozen test was split out of
# the benchmarks pool, so benchmarks/test overlap is expected, not leakage
# into training. It does mean benchmarks is NOT an independent holdout.
EXPECTED_OVERLAP = {frozenset(("benchmarks", "test"))}
# Split-level provenance expectation: synthetic splits must contain only
# is_synthetic=True traces, real splits only is_synthetic=False traces
# (human data, when collected, belongs under data/real/ per docs/DATASET.md).
EXPECTED_SYNTHETIC = {
    "benchmarks": True, "dev": True, "test": True,
    "real/dev": False, "real/test": False,
}
_EVENT_KEYS = ("mouse_events", "keyboard_events", "scroll_events", "click_events")
_SKIP_FILES = {"metadata.json", "FROZEN_MANIFEST.json", "manifest.json"}


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _event_hash(trace):
    events = {k: trace.get(k) for k in _EVENT_KEYS + ("task_actions",)}
    return hashlib.sha256(
        json.dumps(events, sort_keys=True, default=str).encode()).hexdigest()


def _anomalies(trace):
    """Schema/realism defects in one trace; never raises on malformed input."""
    out = []
    if not isinstance(trace.get("session_id"), str) or not trace["session_id"]:
        out.append("no_session_id")
    if "visitor_id" in trace and trace["visitor_id"] is not None \
            and not isinstance(trace["visitor_id"], str):
        out.append("malformed_visitor_id")
    timing = {k: trace.get(k) for k in ("start_time", "end_time", "duration_ms")}
    if any(v is None for v in timing.values()):
        out.append("missing_timing_fields")
    elif not all(_is_number(v) for v in timing.values()):
        out.append("malformed_timing_fields")
    elif abs((timing["end_time"] - timing["start_time"]) - timing["duration_ms"]) > 2:
        out.append("duration_mismatch")
    for key in _EVENT_KEYS:
        events = trace.get(key)
        if events is None:
            continue
        if not isinstance(events, list) \
                or any(not isinstance(e, dict) or not _is_number(e.get("t"))
                       for e in events):
            out.append(f"malformed_{key}")
            continue
        ts = [e["t"] for e in events]
        if ts != sorted(ts):
            out.append(f"{key}_nonmonotonic")
        if any(t < 0 for t in ts):
            out.append(f"{key}_negative_t")
    signals = trace.get("browser_signals")
    if signals is not None and not isinstance(signals, dict):
        out.append("malformed_browser_signals")
    elif isinstance(signals, dict):
        ua, platform = signals.get("user_agent", ""), signals.get("platform", "")
        if not isinstance(ua, str) or not isinstance(platform, str):
            out.append("malformed_browser_signals")
        elif ("Windows" in ua and platform == "MacIntel") \
                or ("Macintosh" in ua and platform == "Win32"):
            out.append("ua_platform_mismatch")
    return out


def _load_split(split_dir):
    """Load traces, collecting per-file errors instead of raising.

    Returns (traces, load_errors). Mirrors load_traces_from_dir's layout
    (class subdirectories, else any JSON under the split) but reports
    corrupt JSON, non-object JSON, and unreadable files as errors rather
    than crashing or silently dropping them.
    """
    split_dir = Path(split_dir)
    if not split_dir.is_dir():
        return [], [f"split directory missing: {split_dir}"]
    files = []
    for cls_dir_name in CLASS_DIRS:
        cls_dir = split_dir / cls_dir_name
        if cls_dir.is_dir():
            files.extend(sorted(cls_dir.glob("*.json")))
    if not files:
        files = [f for f in sorted(split_dir.rglob("*.json"))
                 if f.name not in _SKIP_FILES]
    traces, errors = [], []
    overlay = load_provenance_overlay(split_dir)
    for path in files:
        try:
            with open(path, "r", encoding="utf-8") as fp:
                data = json.load(fp)
        except (OSError, ValueError) as exc:  # unreadable or corrupt JSON
            errors.append(f"{path.name}: {type(exc).__name__}: {exc}")
            continue
        if not isinstance(data, dict):
            errors.append(f"{path.name}: trace JSON is not an object")
            continue
        traces.append(apply_provenance_overlay(data, split_dir, path, overlay))
    return traces, errors


def _counter(values):
    return dict(collections.Counter(
        v if isinstance(v, str) else repr(v) for v in values))


def validate_splits(data_dir, split_names):
    data_dir = Path(data_dir)
    traces_by_split = {}
    report = {"splits": {}, "overlaps": {}, "errors": [], "warnings": [],
              "ok": True}

    def fail(message):
        report["errors"].append(message)
        report["ok"] = False

    for name in split_names:
        traces, load_errors = _load_split(data_dir / name)
        traces_by_split[name] = traces
        prov = collections.Counter(
            e for t in traces for e in provenance_errors(t))
        expected = EXPECTED_SYNTHETIC.get(name)
        if expected is not None:
            # Only count traces that are otherwise honestly labelled, so
            # one defect is not double-counted.
            wrong_split = sum(
                1 for t in traces
                if type(t.get("is_synthetic")) is bool
                and t["is_synthetic"] is not expected
                and not provenance_errors(t))
            if wrong_split:
                prov["is_synthetic_wrong_for_split"] += wrong_split
        anomalies = collections.Counter(a for t in traces for a in _anomalies(t))
        invalid_labels = sum(
            1 for t in traces
            if normalize_class_label(t.get("ground_truth_label")) not in CLASSES)
        missing_subtype = sum(
            1 for t in traces
            if not isinstance(t.get("subtype"), str) or not t["subtype"])
        report["splits"][name] = {
            "total": len(traces),
            "classes": _counter(t.get("ground_truth_label") for t in traces),
            "subtypes": _counter(extract_subtype(t) for t in traces),
            "tasks": _counter(t.get("task") for t in traces),
            "missing_subtype_field": missing_subtype,
            "invalid_labels": invalid_labels,
            "provenance_errors": sum(prov.values()),
            "provenance_error_kinds": dict(prov),
            "anomalies": dict(anomalies),
            "load_errors": load_errors,
        }
        if not traces:
            fail(f"{name}: split is empty or missing (0 traces loaded)")
        for err in load_errors:
            fail(f"{name}: unreadable/malformed trace file: {err}")
        if prov:
            fail(f"{name}: {sum(prov.values())} provenance errors {dict(prov)}")
        if invalid_labels:
            fail(f"{name}: {invalid_labels} traces with invalid/missing "
                 f"ground_truth_label (valid: {list(CLASSES)})")
        if missing_subtype:
            fail(f"{name}: {missing_subtype} traces missing subtype field")
        if anomalies:
            fail(f"{name}: {sum(anomalies.values())} schema anomalies "
                 f"{dict(anomalies)}")

    names = list(split_names)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            overlap = {}
            for label, fn in (("session", lambda t: t.get("session_id")),
                              ("visitor", lambda t: t.get("visitor_id")),
                              ("events", _event_hash)):
                ids_a = {fn(t) for t in traces_by_split[a]}
                ids_b = {fn(t) for t in traces_by_split[b]}
                # Missing IDs are anomalies (reported above), not overlap.
                ids_a = {v for v in ids_a if isinstance(v, str) and v} \
                    if label != "events" else ids_a
                ids_b = {v for v in ids_b if isinstance(v, str) and v} \
                    if label != "events" else ids_b
                overlap[label] = len(ids_a & ids_b)
            report["overlaps"][f"{a}-{b}"] = overlap
            if any(overlap.values()) and frozenset((a, b)) not in EXPECTED_OVERLAP:
                fail(f"{a}-{b} overlap: {overlap}")
            elif any(overlap.values()):
                report["warnings"].append(
                    f"{a}-{b} overlap {overlap} (expected: test split from "
                    "benchmarks pool; benchmarks is not an independent holdout)")
    return report


def main():
    parser = argparse.ArgumentParser(description="Validate SentinelTrace disk dataset splits")
    parser.add_argument("--data-dir", type=Path, default=BASE_DIR / "data")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true",
                        help="Also exit 1 on warnings (expected benchmarks/test overlap)")
    args = parser.parse_args()
    report = validate_splits(args.data_dir, DEFAULT_SPLITS)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, s in report["splits"].items():
            print(f"{name}: N={s['total']} classes={s['classes']} "
                  f"provenance_errors={s['provenance_errors']} "
                  f"invalid_labels={s['invalid_labels']} "
                  f"missing_subtype={s['missing_subtype_field']} "
                  f"anomalies={s['anomalies']} load_errors={len(s['load_errors'])}")
        for pair, overlap in report["overlaps"].items():
            if any(overlap.values()):
                print(f"overlap {pair}: {overlap}")
        for error in report["errors"]:
            print(f"ERROR: {error}")
        for warning in report["warnings"]:
            print(f"WARNING: {warning}")
        print("OK" if report["ok"] and not report["warnings"]
              else "ISSUES FOUND (see errors/warnings)")
    if not report["ok"] or (args.strict and report["warnings"]):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
