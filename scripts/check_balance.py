"""
scripts/check_balance.py

Verifies class/task balance in the sessions database and in the disk
dataset splits. Exits non-zero when:
  - any class or task is missing from the DB grid (single-class or
    single-task data cannot PASS), rows carry unknown class/task, or
    the largest/smallest non-zero cell ratio exceeds --threshold;
  - any disk split is empty/missing, missing a class, has invalid
    labels, or its class ratio exceeds --threshold (the real splits
    are automation-only today, so this currently FAILs -- that gap is
    real, see docs/DATASET.md, and must not be hidden behind a PASS);
  - the session DB errors for any reason other than a fresh clone
    (missing sessions table / no rows), which falls back to the
    disk-split check alone and exits with that check's verdict.

Usage:
    python scripts/check_balance.py [--threshold N] [--quiet]
"""

import sys
import math
import argparse
from pathlib import Path

# Add project root to path so we can import packages (cwd-independent)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


VALID_CLASSES = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]
VALID_TASKS   = ["shopping", "travel", "forum"]


def calculate_chi2(contingency_table):
    """
    Computes chi-squared statistic and approximate p-value from a 2D contingency grid.
    Works with pure python / math so no heavy C compiler dependency is required.
    """
    row_sums = [sum(row) for row in contingency_table]
    col_sums = [sum(contingency_table[r][c] for r in range(len(contingency_table))) for c in range(len(contingency_table[0]))]
    total = sum(row_sums)
    if total == 0:
        return 0.0, 1.0

    chi2 = 0.0
    for r in range(len(contingency_table)):
        for c in range(len(contingency_table[0])):
            expected = (row_sums[r] * col_sums[c]) / total if total > 0 else 0.0
            observed = contingency_table[r][c]
            if expected > 0:
                chi2 += ((observed - expected) ** 2) / expected

    dof = (len(row_sums) - 1) * (len(col_sums) - 1)

    # Try scipy if installed
    try:
        from scipy.stats import chi2 as scipy_chi2
        p_value = 1.0 - scipy_chi2.cdf(chi2, dof)
    except Exception:
        # Wilson-Hilferty transformation approximation for chi2 survival function
        if dof > 0 and chi2 > 0:
            z = math.pow(chi2 / dof, 1/3) - (1 - 2/(9*dof))
            z /= math.sqrt(2/(9*dof))
            # Standard normal CDF approximation
            p_value = 0.5 * math.erfc(z / math.sqrt(2))
        else:
            p_value = 1.0

    return chi2, max(0.0, min(1.0, p_value))


def _is_missing_table(exc):
    """True only for the fresh-clone case: DB reachable, sessions table absent."""
    msg = str(exc).lower()
    return "no such table" in msg or (
        "does not exist" in msg and "sessions" in msg)


def _fetch_db_rows():
    """Return (rows, error). error is None, "fresh", or the exception.

    DB imports live here so an invalid DATABASE_URL (which can raise at
    import time in packages.database.db) is reported as a DB error
    instead of crashing before the disk check runs.
    """
    db = None
    try:
        from packages.database.db import get_db
        from packages.database.models import SessionRecord
        db = next(get_db())
        rows = db.query(
            SessionRecord.ground_truth_label,
            SessionRecord.task
        ).all()
        return rows, None
    except Exception as exc:
        return None, ("fresh" if _is_missing_table(exc) else exc)
    finally:
        if db is not None:
            db.close()


def main():
    parser = argparse.ArgumentParser(description="Check class/task balance in session DB")
    parser.add_argument("--threshold", type=float, default=3.0,
                        help="Max ratio of largest to smallest non-zero cell (default: 3.0)")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress table output; only print summary and errors")
    args = parser.parse_args()

    rows, db_error = _fetch_db_rows()
    if db_error == "fresh" or (db_error is None and not rows):
        print("Note: no sessions in database (fresh clone); "
              "reporting disk-split balance only.")
        disk_ok = check_disk_split_balance(quiet=args.quiet,
                                           threshold=args.threshold)
        print("PASS: Disk-split balance within acceptable range."
              if disk_ok else
              "FAIL: Disk-split balance check failed (see above).")
        sys.exit(0 if disk_ok else 1)
    if db_error is not None:
        # A misconfigured/unreachable DB is a failure, not a fresh clone:
        # still show disk balance, but never exit 0 / PASS.
        print(f"ERROR: session DB unavailable ({type(db_error).__name__}: "
              f"{db_error}); reporting disk-split balance only.")
        check_disk_split_balance(quiet=args.quiet, threshold=args.threshold)
        print("FAIL: Session DB check could not run.")
        sys.exit(1)

    # Build count grid
    grid = {(cls, task): 0 for cls in VALID_CLASSES for task in VALID_TASKS}
    unknown_rows = []
    for row in rows:
        cls = row.ground_truth_label or "UNKNOWN"
        task = row.task or "UNKNOWN"
        if cls == "BOT":
            cls = "TRADITIONAL_AUTOMATION"
        elif cls == "AI_AGENT":
            cls = "AGENTIC_AI"
        if (cls, task) in grid:
            grid[(cls, task)] += 1
        else:
            unknown_rows.append((cls, task))

    total = sum(grid.values())
    class_totals = {c: sum(grid[(c, t)] for t in VALID_TASKS)
                    for c in VALID_CLASSES}
    task_totals = {t: sum(grid[(c, t)] for c in VALID_CLASSES)
                   for t in VALID_TASKS}
    missing_classes = [c for c, n in class_totals.items() if n == 0]
    missing_tasks = [t for t, n in task_totals.items() if n == 0]

    if not args.quiet:
        col_width = max(len(t) for t in VALID_TASKS) + 4
        cls_width = max(len(c) for c in VALID_CLASSES) + 4
        header = " " * cls_width + "".join(t.ljust(col_width) for t in VALID_TASKS) + "  TOTAL"
        print("\n" + "=" * len(header))
        print("  SESSION CLASS / TASK BALANCE")
        print("=" * len(header))
        print(header)
        print("-" * len(header))
        for cls in VALID_CLASSES:
            cells = "".join(str(grid[(cls, t)]).ljust(col_width) for t in VALID_TASKS)
            print(f"{cls.ljust(cls_width)}{cells}  {class_totals[cls]}")
        print("-" * len(header))
        col_totals = "".join(str(task_totals[t]).ljust(col_width) for t in VALID_TASKS)
        print(f"{'TOTAL'.ljust(cls_width)}{col_totals}  {total}")
        print("=" * len(header))
        print("\nClass distribution:")
        for cls in VALID_CLASSES:
            pct = 100 * class_totals[cls] / total if total > 0 else 0
            print(f"  {cls}: {class_totals[cls]} ({pct:.1f}%)")

    failures = []
    if unknown_rows:
        failures.append(f"{len(unknown_rows)} rows with unrecognized "
                        f"class/task combinations: {sorted(set(unknown_rows))}")
    if missing_classes:
        failures.append(f"missing classes {missing_classes} in session DB")
    if missing_tasks:
        failures.append(f"missing tasks {missing_tasks} in session DB")

    non_zero = [v for v in grid.values() if v > 0]
    ratio = max(non_zero) / min(non_zero) if non_zero else float("inf")
    print(f"\nBalance ratio (max/min non-zero): {ratio:.2f}  (threshold: {args.threshold:.1f})")
    if ratio > args.threshold:
        failures.append(f"balance ratio {ratio:.2f} exceeds threshold "
                        f"{args.threshold:.1f}")

    contingency = [[grid[(cls, t)] for t in VALID_TASKS] for cls in VALID_CLASSES]
    if min(min(row) for row in contingency) >= 1:
        chi2, p_val = calculate_chi2(contingency)
        print(f"Chi-squared statistic: {chi2:.2f}, p-value (class | task): {p_val:.4f}  "
              f"(p < 0.05 indicates potential task-label correlation)")
    else:
        print("Chi-squared: some cells have 0 counts (more balanced data needed for asymptotic test)")

    disk_ok = check_disk_split_balance(quiet=args.quiet,
                                       threshold=args.threshold)
    if not disk_ok:
        failures.append("disk-split balance check failed (see above)")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        sys.exit(1)
    print(f"\nPASS: Balance ratio {ratio:.2f} is within acceptable range "
          "and disk splits are balanced.")
    sys.exit(0)


def check_disk_split_balance(quiet: bool = False, threshold: float = 3.0,
                             splits=None) -> bool:
    """Class/task/source/subtype balance for disk splits; True iff balanced.

    A split fails when it is empty/missing/unreadable, missing any valid
    class, contains invalid labels, or its largest/smallest class count
    ratio exceeds threshold. --quiet suppresses the table but not the
    failure summary. `splits` (name -> trace list) is injectable for tests.
    """
    from collections import Counter
    from packages.detection.dataset_splits import (
        DEV_DIR,
        REAL_DEV_DIR,
        REAL_TEST_DIR,
        TEST_DIR,
        classify_data_source,
        extract_subtype,
        load_traces_from_dir,
        normalize_class_label,
    )

    failures = []
    if splits is None:
        splits = {}
        for name, split_dir in [("dev", DEV_DIR), ("test", TEST_DIR),
                                ("real_dev", REAL_DEV_DIR),
                                ("real_test", REAL_TEST_DIR)]:
            try:
                splits[name] = load_traces_from_dir(split_dir)
            except Exception as exc:  # corrupt trace JSON etc.
                splits[name] = []
                failures.append(f"[{name}] unreadable split "
                                f"({type(exc).__name__}: {exc})")

    if not quiet:
        print("\n" + "=" * 68)
        print("  DISK SPLIT BALANCE (CLASS / TASK / SOURCE / SUBTYPE)")
        print("=" * 68)
    for name, traces in splits.items():
        if not traces:
            failures.append(f"[{name}] empty or missing split")
            if not quiet:
                print(f"  [{name}] empty or missing")
            continue
        cls_c = Counter(normalize_class_label(t.get("ground_truth_label"))
                        for t in traces)
        task_c = Counter(str(t.get("task", "unknown")) for t in traces)
        src_c = Counter(
            classify_data_source(t.get("data_source")) or "unknown"
            for t in traces)
        sub_c = Counter(extract_subtype(t) for t in traces)
        missing_cls = [c for c in VALID_CLASSES if cls_c.get(c, 0) == 0]
        invalid_cls = [c for c in cls_c if c not in VALID_CLASSES]
        counts = [cls_c.get(c, 0) for c in VALID_CLASSES]
        ratio = max(counts) / min(counts) if min(counts) > 0 else float("inf")
        if missing_cls:
            failures.append(f"[{name}] missing classes {missing_cls}")
        if invalid_cls:
            failures.append(f"[{name}] invalid class labels {invalid_cls}")
        if not missing_cls and ratio > threshold:
            failures.append(f"[{name}] class balance ratio {ratio:.2f} "
                            f"exceeds threshold {threshold:.1f}")
        if not quiet:
            print(f"  [{name}] N={len(traces)} | classes={dict(cls_c)} | "
                  f"tasks={dict(task_c)} | provenance={dict(src_c)}")
            print(f"          subtypes ({len(sub_c)}): "
                  f"{dict(sorted(sub_c.items()))}")
            if missing_cls:
                print(f"          GAP WARNING: missing classes {missing_cls} in {name}")
    for failure in failures:
        print(f"  FAIL: disk-split balance: {failure}")
    return not failures


if __name__ == "__main__":
    main()
