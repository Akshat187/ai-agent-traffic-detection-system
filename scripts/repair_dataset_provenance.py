"""Repair legacy synthetic-provenance labels without fabricating data.

data/benchmarks and data/test were simulator-generated but legacy files
carry is_synthetic=False and no subtype. This tool (dry-run by default)
reports, and with --apply fixes, exactly those two fields:
is_synthetic=True and subtype="legacy_simulator_unknown" (honest: the
original subtype was not recorded; it is never guessed).

It does NOT touch data/test by default: that split is frozen by SHA-256
manifest, so relabelling it is an owner decision requiring a manifest
regeneration. Pass --include-frozen-test explicitly for that.

Schema anomalies (ua_platform_mismatch, duration_mismatch) are reported
by validate_dataset.py and are NOT rewritten here: fixing them would
mean inventing trace content. Regenerate synthetic data instead.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LEGACY_SUBTYPE = "legacy_simulator_unknown"


def repair_split(split_dir: Path, *, apply: bool) -> dict:
    changed = scanned = 0
    for path in sorted(split_dir.rglob("*.json")):
        if path.name == "FROZEN_MANIFEST.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or not ({"label","ground_truth_label"} & set(data)):
            continue
        scanned += 1
        source = str(data.get("data_source") or "")
        legacy = (data.get("is_synthetic") is False
                  and source.startswith(("synthetic", "benchmark_")))
        missing_subtype = not data.get("subtype")
        if not (legacy or (missing_subtype and data.get("is_synthetic"))):
            continue
        changed += 1
        if apply:
            if legacy:
                data["is_synthetic"] = True
            if missing_subtype:
                # data_source records the real subtype (benchmark_<subtype>);
                # only fall back to unknown when it truly is not recorded.
                derived = source
                for prefix in ("benchmark_", "synthetic_"):
                    if derived.startswith(prefix):
                        derived = derived[len(prefix):]
                        break
                data["subtype"] = derived or LEGACY_SUBTYPE
            path.write_text(json.dumps(data, indent=2) + "\n",
                            encoding="utf-8")
    return {"split": split_dir.name, "scanned": scanned,
            "would_change" if not apply else "changed": changed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true",
                        help="write fixes (default: dry-run report only)")
    parser.add_argument("--include-frozen-test", action="store_true",
                        help="also repair frozen data/test (owner decision; "
                             "regenerate FROZEN_MANIFEST.json afterwards)")
    parser.add_argument("--data-dir", default=str(BASE_DIR / "data"))
    args = parser.parse_args(argv)
    data_dir = Path(args.data_dir)
    splits = ["benchmarks"] + (["test"] if args.include_frozen_test else [])
    for split in splits:
        print(json.dumps(repair_split(data_dir / split, apply=args.apply)))
    if not args.apply:
        print("dry-run only; re-run with --apply to write", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
