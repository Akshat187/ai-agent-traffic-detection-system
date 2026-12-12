"""
scripts/check_leakage.py

Detects task-label leakage in the session dataset.
Evaluates whether structural metadata (task, data_source, visitor_id)
predicts class label without any behavioral features.
Uses visitor-grouped train/test split to prevent within-visitor leakage.

Also audits the disk splits (benchmarks/dev/test/real_dev/real_test):
every split pair for session/visitor overlap, and the training corpus
against every split (incl. benchmarks) for visitor and exact
feature-vector overlap. Empty/missing/unreadable splits fail the audit.
The benchmarks<->test overlap is expected by construction (frozen test
was split out of the benchmarks pool) and is reported as a NOTE, not a
pass: benchmarks is not an independent holdout.

A session-DB error other than a fresh clone (missing sessions table /
too few rows) fails the check; it is never reported as PASS.

Usage:
    python scripts/check_leakage.py [--threshold 0.50] [--quiet]
"""

import sys
import random
import argparse
from collections import Counter
from itertools import combinations
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def encode_categorical(values):
    unique = list(sorted(set(values)))
    mapping = {val: i for i, val in enumerate(unique)}
    return [mapping[v] for v in values], unique


class SimpleDecisionStump:
    """
    Lightweight rule/stump classifier to test structural predictive power
    without requiring external C-compiled ML binaries.
    """
    def __init__(self):
        self.rules = {}
        self.default_class = 0

    def fit(self, X, y):
        # Find majority class for each unique feature tuple
        groups = {}
        for feat, label in zip(X, y):
            key = tuple(feat)
            groups.setdefault(key, []).append(label)

        for key, labels in groups.items():
            counts = Counter(labels)
            self.rules[key] = counts.most_common(1)[0][0]

        all_counts = Counter(y)
        self.default_class = all_counts.most_common(1)[0][0] if all_counts else 0

    def predict(self, X):
        return [self.rules.get(tuple(feat), self.default_class) for feat in X]


def _is_missing_table(exc):
    """True only for the fresh-clone case: DB reachable, sessions table absent."""
    msg = str(exc).lower()
    return "no such table" in msg or (
        "does not exist" in msg and "sessions" in msg)


def _fetch_db_rows():
    """Return (rows, error). error is None, "fresh", or the exception.

    DB imports live here so an invalid DATABASE_URL (which can raise at
    import time in packages.database.db) is reported as a DB error
    instead of crashing before the disk audit runs.
    """
    db = None
    try:
        from packages.database.db import get_db
        from packages.database.models import SessionRecord
        db = next(get_db())
        rows = db.query(
            SessionRecord.task,
            SessionRecord.data_source,
            SessionRecord.ground_truth_label,
            SessionRecord.visitor_id
        ).filter(
            SessionRecord.ground_truth_label.isnot(None)
        ).all()
        return rows, None
    except Exception as exc:
        return None, ("fresh" if _is_missing_table(exc) else exc)
    finally:
        if db is not None:
            db.close()


def main():
    parser = argparse.ArgumentParser(description="Check for task-label leakage in session DB")
    parser.add_argument("--threshold", type=float, default=0.55,
                        help="Max allowed accuracy using structural-only features (default: 0.55)")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress detailed output")
    args = parser.parse_args()

    rows, db_error = _fetch_db_rows()
    if db_error is not None and db_error != "fresh":
        print(f"ERROR: session DB unavailable ({type(db_error).__name__}: "
              f"{db_error}); DB leakage check could not run.")
        disk_ok = check_disk_split_leakage(quiet=args.quiet)
        print("FAIL: Session DB check could not run; disk-split audit "
              + ("passed." if disk_ok else "also FAILED."))
        sys.exit(1)
    if db_error == "fresh":
        rows = []

    if len(rows) < 20:
        print(f"Note: {len(rows)} labeled sessions found. Need >= 20 for DB leakage check.")
        disk_ok = check_disk_split_leakage(quiet=args.quiet)
        if disk_ok:
            print("PASS: Insufficient DB data; disk-split audit passed.")
        else:
            print("FAIL: Insufficient DB data; disk-split audit FAILED.")
        sys.exit(0 if disk_ok else 1)

    tasks = [r.task or "unknown" for r in rows]
    sources = [r.data_source or "unknown" for r in rows]
    visitors = [r.visitor_id or "unknown" for r in rows]

    # Normalize labels
    raw_labels = [r.ground_truth_label or "UNKNOWN" for r in rows]
    labels = []
    for l in raw_labels:
        if l == "BOT":
            labels.append("TRADITIONAL_AUTOMATION")
        elif l == "AI_AGENT":
            labels.append("AGENTIC_AI")
        else:
            labels.append(l)

    y, label_names = encode_categorical(labels)
    X_task, _ = encode_categorical(tasks)
    X_src, _ = encode_categorical(sources)

    # Feature matrix from structural attributes (task, data_source)
    X = [[t, s] for t, s in zip(X_task, X_src)]

    # Grouped train/test split by visitor_id
    unique_visitors = list(set(visitors))
    rng = random.Random(42)
    rng.shuffle(unique_visitors)
    split_point = int(len(unique_visitors) * 0.8)
    train_visitors = set(unique_visitors[:split_point])

    train_indices = [i for i, v in enumerate(visitors) if v in train_visitors]
    test_indices = [i for i, v in enumerate(visitors) if v not in train_visitors]

    if len(test_indices) < 5:
        # Fallback to stratified random split if visitor clusters are small
        indices = list(range(len(rows)))
        rng.shuffle(indices)
        train_indices = indices[:int(len(rows) * 0.8)]
        test_indices = indices[int(len(rows) * 0.8):]

    X_train = [X[i] for i in train_indices]
    y_train = [y[i] for i in train_indices]
    X_test = [X[i] for i in test_indices]
    y_test = [y[i] for i in test_indices]

    clf = SimpleDecisionStump()
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)

    correct = sum(1 for p, actual in zip(y_pred, y_test) if p == actual)
    accuracy = correct / len(y_test) if y_test else 0.0
    random_baseline = 1.0 / len(label_names) if label_names else 0.333

    if not args.quiet:
        print(f"\nLeakage Check: {len(rows)} sessions across {len(unique_visitors)} unique visitors")
        print(f"Train/Test split: {len(X_train)} / {len(X_test)} sessions")
        print(f"\nStructural metadata accuracy (task, data_source only): {accuracy:.3f}")
        print(f"Random chance baseline: {random_baseline:.3f}")
        print(f"Leakage threshold: {args.threshold:.3f}")
        print(f"Labels evaluated: {label_names}")

    disk_ok = check_disk_split_leakage(quiet=args.quiet)
    if accuracy > args.threshold or not disk_ok:
        if accuracy > args.threshold:
            print(f"\nFAIL: Structural metadata accuracy {accuracy:.3f} > threshold {args.threshold:.3f}")
            print("      Class labels may correlate too strongly with structural task attributes.")
        if not disk_ok:
            print("\nFAIL: Disk-split leakage audit failed (see above).")
        sys.exit(1)

    print(f"\nPASS: Structural metadata accuracy {accuracy:.3f} <= threshold {args.threshold:.3f}")
    print("      No systemic task-to-label leakage detected; disk-split audit passed.")
    sys.exit(0)


# Overlap expected by construction: frozen test was split out of the
# benchmarks pool. Reported, never counted as independent-holdout evidence.
EXPECTED_OVERLAP_PAIRS = {frozenset(("benchmarks", "test"))}


def _ids(traces, key):
    return {t.get(key) for t in traces
            if isinstance(t.get(key), str) and t.get(key)}


def _visitor_ids(traces):
    out = set()
    for t in traces:
        vid = t.get("visitor_id") or t.get("session_id")
        if isinstance(vid, str) and vid:
            out.add(vid)
    return out


def check_disk_split_leakage(quiet: bool = False, splits=None,
                             train_samples=None) -> bool:
    """
    Audits disk dataset splits (benchmarks/dev/test/real_dev/real_test)
    and training loaders for:
      1. Cross-split session_id/visitor_id overlap for every split pair
         (benchmarks<->test expected by construction; see NOTE)
      2. Exact feature-vector and visitor overlap between the training
         corpus and every eval split, including benchmarks
      3. Provenance errors (synthetic dev traces marked is_synthetic=False,
         real traces marked is_synthetic=True)
    Empty/missing/unreadable splits and an empty training corpus fail.
    `splits` (name -> trace list) and `train_samples` are injectable for tests.
    """
    from packages.core.features import extract_all_features
    from packages.detection.dataset_splits import (
        BENCHMARKS_DIR,
        DEV_DIR,
        REAL_DEV_DIR,
        REAL_TEST_DIR,
        TEST_DIR,
        load_traces_from_dir,
        provenance_errors,
    )
    from packages.detection.ml_classifier import BehavioralClassifier

    ok = True
    if splits is None:
        splits = {}
        for name, split_dir in [("benchmarks", BENCHMARKS_DIR),
                                ("dev", DEV_DIR), ("test", TEST_DIR),
                                ("real_dev", REAL_DEV_DIR),
                                ("real_test", REAL_TEST_DIR)]:
            try:
                splits[name] = load_traces_from_dir(split_dir)
            except Exception as exc:  # corrupt trace JSON etc.
                splits[name] = []
                ok = False
                print(f"  FAIL: [{name}] unreadable split "
                      f"({type(exc).__name__}: {exc})")

    if not quiet:
        print("\n" + "=" * 65)
        print("  DISK SPLIT LEAKAGE & PROVENANCE AUDIT")
        print("=" * 65)

    for name, traces in splits.items():
        if not traces:
            ok = False
            print(f"  FAIL: [{name}] empty or missing split; "
                  "leakage audit cannot pass without it")

    for a, b in combinations(splits, 2):
        ta, tb = splits[a], splits[b]
        if not ta or not tb:
            continue  # already failed above; overlap is meaningless
        sid_ov = _ids(ta, "session_id") & _ids(tb, "session_id")
        vid_ov = _visitor_ids(ta) & _visitor_ids(tb)
        expected = frozenset((a, b)) in EXPECTED_OVERLAP_PAIRS
        if (sid_ov or vid_ov) and not expected:
            ok = False
        if not quiet:
            note = (" (NOTE: expected, test split from benchmarks pool; "
                    "benchmarks is not an independent holdout)"
                    if expected and (sid_ov or vid_ov) else "")
            print(f"  {a:<10} vs {b:<10}: session_overlap={len(sid_ov)}, "
                  f"visitor_overlap={len(vid_ov)}{note}")

    # Training corpus vs every eval split, including benchmarks
    if train_samples is None:
        try:
            from scripts.train_model import load_labeled_dataset
            train_samples = load_labeled_dataset()
        except Exception as exc:
            train_samples = []
            ok = False
            print(f"  FAIL: training corpus could not be loaded "
                  f"({type(exc).__name__}: {exc})")
    if not train_samples:
        ok = False
        print("  FAIL: training corpus is empty; train/eval overlap "
              "audit cannot pass without it")
    else:
        probe = BehavioralClassifier()
        train_vecs = {tuple(round(float(x), 4) for x in vec)
                      for vec, _, _ in train_samples}
        train_groups = {grp for _, _, grp in train_samples}
        for name, traces in splits.items():
            if not traces:
                continue
            vec_ov = 0
            vid_ov = 0
            try:
                for tr in traces:
                    vid = tr.get("visitor_id") or tr.get("session_id")
                    if isinstance(vid, str) and vid in train_groups:
                        vid_ov += 1
                    vec = tuple(round(float(x), 4) for x in
                                probe.extract_feature_vector(
                                    extract_all_features(tr)))
                    if vec in train_vecs:
                        vec_ov += 1
            except Exception as exc:  # malformed trace: fail, don't crash
                ok = False
                print(f"  FAIL: [{name}] feature extraction failed "
                      f"({type(exc).__name__}: {exc})")
            if vec_ov > 0 or vid_ov > 0:
                ok = False
            if not quiet:
                print(f"  train      vs {name:<10}: visitor_overlap={vid_ov}, "
                      f"exact_vec_overlap={vec_ov}")

    # Provenance honesty: mutable dev must be honestly marked synthetic;
    # real splits must not contain synthetic-marked traces. Legacy
    # benchmarks/test defects are frozen/read-only: reported as NOTE
    # (validate_dataset.py fails on them), not silently passed here.
    dev_bad = [t.get("session_id") for t in splits.get("dev", [])
               if provenance_errors(t)]
    if dev_bad:
        ok = False
        print(f"  FAIL: data/dev has {len(dev_bad)} traces with "
              "provenance errors (see validate_dataset.py)!")
    elif splits.get("dev") and not quiet:
        print("  data/dev provenance    : PASS (all synthetic traces marked is_synthetic=True)")
    for name in ("real_dev", "real_test"):
        real_bad = [t.get("session_id") for t in splits.get(name, [])
                    if provenance_errors(t)]
        if real_bad:
            ok = False
            print(f"  FAIL: data/real {name} has {len(real_bad)} traces "
                  "with provenance errors!")
    if not quiet:
        for name in ("benchmarks", "test"):
            legacy_bad = sum(1 for t in splits.get(name, [])
                             if provenance_errors(t))
            if legacy_bad:
                print(f"  NOTE: legacy data/{name} has {legacy_bad} "
                      "simulator traces with provenance defects "
                      "(validate_dataset.py fails on these; "
                      "frozen data not rewritten).")

    return ok


if __name__ == "__main__":
    main()
