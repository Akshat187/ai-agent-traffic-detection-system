"""Dataset-quality validator for SentinelTrace disk splits (Phase 6).

Reports, per split: counts by class/subtype/task, provenance errors
(synthetic-source traces not marked is_synthetic), missing subtypes,
schema anomalies, and cross-split session/visitor/event overlap.
Known legacy issues (frozen data/test and its parent data/benchmarks
pool carry is_synthetic=False and no subtype field) are reported as
warnings; --strict turns every warning into a failure. Frozen data is
never modified by this script.

Usage:
    python scripts/validate_dataset.py [--json] [--strict]
"""
import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.detection.dataset_splits import extract_subtype, load_traces_from_dir

DEFAULT_SPLITS = ["benchmarks", "dev", "test", "real/dev", "real/test"]
# Pairs where overlap is by construction: frozen test was split out of
# the benchmarks pool, so benchmarks/test overlap is expected, not leakage
# into training. It does mean benchmarks is NOT an independent holdout.
EXPECTED_OVERLAP = {("benchmarks", "test")}


def _event_hash(trace):
    events = {k: trace.get(k) for k in
              ("mouse_events", "keyboard_events", "scroll_events",
               "click_events", "task_actions")}
    return hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest()


def _anomalies(trace):
    out = []
    if not trace.get("session_id"):
        out.append("no_session_id")
    if trace.get("duration_ms") is not None and trace.get("start_time") and trace.get("end_time"):
        if abs((trace["end_time"] - trace["start_time"]) - trace["duration_ms"]) > 2:
            out.append("duration_mismatch")
    for key in ("mouse_events", "keyboard_events", "scroll_events", "click_events"):
        ts = [e.get("t", 0) for e in trace.get(key) or []]
        if ts != sorted(ts):
            out.append(f"{key}_nonmonotonic")
        if any(t < 0 for t in ts):
            out.append(f"{key}_negative_t")
    signals = trace.get("browser_signals") or {}
    ua, platform = signals.get("user_agent", ""), signals.get("platform", "")
    if ("Windows" in ua and platform == "MacIntel") or ("Macintosh" in ua and platform == "Win32"):
        out.append("ua_platform_mismatch")
    return out


def validate_splits(data_dir, split_names):
    data_dir = Path(data_dir)
    traces_by_split = {}
    report = {"splits": {}, "overlaps": {}, "warnings": [], "ok": True}
    for name in split_names:
        traces = load_traces_from_dir(data_dir / name)
        traces_by_split[name] = traces
        provenance_errors = sum(
            1 for t in traces
            if str(t.get("data_source", "")).startswith(("benchmark_", "synthetic_"))
            and not t.get("is_synthetic"))
        anomalies = collections.Counter(a for t in traces for a in _anomalies(t))
        report["splits"][name] = {
            "total": len(traces),
            "classes": dict(collections.Counter(t.get("ground_truth_label") for t in traces)),
            "subtypes": dict(collections.Counter(extract_subtype(t) for t in traces)),
            "missing_subtype_field": sum(1 for t in traces if not t.get("subtype")),
            "provenance_errors": provenance_errors,
            "anomalies": dict(anomalies),
        }
        if provenance_errors:
            report["warnings"].append(
                f"{name}: {provenance_errors} synthetic-source traces marked is_synthetic=False")
            report["ok"] = False
    names = list(split_names)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            overlap = {}
            for label, fn in (("session", lambda t: t.get("session_id")),
                              ("visitor", lambda t: t.get("visitor_id")),
                              ("events", _event_hash)):
                overlap[label] = len({fn(t) for t in traces_by_split[a]}
                                      & {fn(t) for t in traces_by_split[b]})
            report["overlaps"][f"{a}-{b}"] = overlap
            if any(overlap.values()) and (a, b) not in EXPECTED_OVERLAP:
                report["warnings"].append(f"{a}-{b} overlap: {overlap}")
                report["ok"] = False
            elif any(overlap.values()):
                report["warnings"].append(
                    f"{a}-{b} overlap {overlap} (expected: test split from benchmarks pool; "
                    "benchmarks is not an independent holdout)")
    return report


def main():
    parser = argparse.ArgumentParser(description="Validate SentinelTrace disk dataset splits")
    parser.add_argument("--data-dir", type=Path, default=BASE_DIR / "data")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true",
                        help="Exit 1 on any warning, including known legacy issues")
    args = parser.parse_args()
    report = validate_splits(args.data_dir, DEFAULT_SPLITS)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, s in report["splits"].items():
            print(f"{name}: N={s['total']} classes={s['classes']} "
                  f"provenance_errors={s['provenance_errors']} "
                  f"missing_subtype={s['missing_subtype_field']} anomalies={s['anomalies']}")
        for pair, overlap in report["overlaps"].items():
            if any(overlap.values()):
                print(f"overlap {pair}: {overlap}")
        for warning in report["warnings"]:
            print(f"WARNING: {warning}")
        print("OK" if report["ok"] and not report["warnings"] else "ISSUES FOUND (see warnings)")
    if args.strict and (not report["ok"] or report["warnings"]):
        sys.exit(1)
    sys.exit(0 if report["ok"] else 1)


if __name__ == "__main__":
    main()
