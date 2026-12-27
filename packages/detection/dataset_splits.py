"""
Dataset Split, Subtype Extraction, and Frozen Test-Set Guard for SentinelTrace.

Enforces strict separation between:
  - Training data (procedural disjoint seeds + data/external/ + data/real/dev/)
  - Dev set (data/dev/ + data/real/dev/) — used for threshold tuning, calibration,
    leave-one-subtype-out validation, and retraining regression gates.
  - Frozen test set (data/test/ + data/real/test/) — NEVER read or modified by
    any training, threshold tuning, calibration, or retraining script.
"""

import hashlib
import math
import json
import os
import random
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
BENCHMARKS_DIR = DATA_DIR / "benchmarks"
DEV_DIR = DATA_DIR / "dev"
TEST_DIR = DATA_DIR / "test"
REAL_DIR = DATA_DIR / "real"
REAL_DEV_DIR = REAL_DIR / "dev"
REAL_TEST_DIR = REAL_DIR / "test"

FROZEN_MANIFEST_NAME = "FROZEN_MANIFEST.json"
CLASS_DIRS = ("human", "traditional_automation", "agentic_ai")
CLASSES = ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI")


class FrozenTestViolationError(RuntimeError):
    """Raised when a frozen test set fails integrity verification or is targeted for modification."""


def wilson_interval(correct: int, total: int, z: float = 1.96) -> Tuple[float, float]:
    """Wilson score interval for a binomial proportion (honest small-n CIs)."""
    if total <= 0:
        return (0.0, 1.0)
    p = correct / total
    denom = 1 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return (max(0.0, (centre - margin) / denom), min(1.0, (centre + margin) / denom))


# Provenance classification shared by the dataset audit scripts. A trace's
# data_source must unambiguously say whether it is simulator-generated or a
# real capture, and is_synthetic must be a real bool agreeing with it.
# Renaming a simulator source (e.g. "simulator_v2") or using a truthy string
# flag ("false") must not evade the check, so unknown/ambiguous sources are
# errors, not silently treated as real.
_SYNTHETIC_SOURCE_TOKENS = (
    "synthetic", "simulator", "simulated", "benchmark", "procedural",
    "generated", "seed_data",
)
_REAL_SOURCE_TOKENS = (
    "real", "capture", "telemetry", "study", "collected", "live_capture",
)


def classify_data_source(source: Any) -> Optional[str]:
    """Return "synthetic", "real", or None (missing/unknown/ambiguous)."""
    if not isinstance(source, str) or not source.strip():
        return None
    lowered = source.lower()
    synthetic = any(token in lowered for token in _SYNTHETIC_SOURCE_TOKENS)
    real = any(token in lowered for token in _REAL_SOURCE_TOKENS)
    if synthetic == real:  # both or neither: cannot verify provenance
        return None
    return "synthetic" if synthetic else "real"


def provenance_errors(trace: Dict[str, Any]) -> List[str]:
    """Provenance defects in one trace; empty list means honestly labelled."""
    errors = []
    kind = classify_data_source(trace.get("data_source"))
    flag = trace.get("is_synthetic")
    if kind is None:
        errors.append("unknown_or_ambiguous_data_source")
    if type(flag) is not bool:  # missing, "false", 0/1, ... are not a bool
        errors.append("is_synthetic_not_bool")
    elif kind == "synthetic" and flag is not True:
        errors.append("synthetic_source_marked_not_synthetic")
    elif kind == "real" and flag is not False:
        errors.append("real_source_marked_synthetic")
    return errors


def normalize_class_label(label: Optional[str]) -> str:
    if not label:
        return "UNKNOWN"
    u = str(label).upper()
    if u == "BOT":
        return "TRADITIONAL_AUTOMATION"
    if u == "AI_AGENT":
        return "AGENTIC_AI"
    return u


def extract_subtype(trace: Dict[str, Any]) -> str:
    """Extracts canonical subtype label from a session trace."""
    if trace.get("subtype"):
        return str(trace["subtype"])

    src = str(trace.get("data_source") or "")
    for prefix in ("benchmark_", "synthetic_", "real_"):
        if src.startswith(prefix):
            val = src[len(prefix):]
            if val:
                return val
    if src:
        return src

    sid = str(trace.get("session_id") or "")
    if sid.startswith("bm_"):
        parts = sid.split("_")
        if len(parts) >= 4:
            return "_".join(parts[2:-2])
    return "unknown"


def sha256_file(path: Path, normalize_eol: bool = True) -> str:
    """Computes SHA-256 hex digest with CRLF->LF normalization on text/JSON datasets for cross-OS consistency."""
    raw = path.read_bytes()
    if normalize_eol and path.suffix.lower() in (".json", ".txt", ".md"):
        raw = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def canonical_file_size(path: Path) -> int:
    raw = path.read_bytes()
    if path.suffix.lower() in (".json", ".txt", ".md"):
        return len(raw.replace(b"\r\n", b"\n"))
    return len(raw)


def is_inside_frozen_test(path: Path) -> bool:
    """Returns True if `path` resides inside data/test or data/real/test."""
    resolved = path.resolve()
    for frozen_root in (TEST_DIR.resolve(), REAL_TEST_DIR.resolve()):
        if resolved == frozen_root or frozen_root in resolved.parents:
            return True
    return False


def assert_not_frozen_test(path: Path, action: str = "access") -> None:
    """Guard for training/tuning/retrain/generator scripts so they can never touch frozen test data."""
    if is_inside_frozen_test(path):
        raise FrozenTestViolationError(
            f"Refusing to {action} frozen test path {path}. "
            "Training, tuning, generation, and retraining scripts must only touch dev/train splits."
        )


def provenance_overlay_path(split_dir: Path) -> Path:
    """Overlay lives beside (never inside) a frozen split directory."""
    return split_dir.parent / f"{split_dir.name}_provenance_overlay.json"


def load_provenance_overlay(split_dir: Path) -> Dict[str, Dict[str, Any]]:
    path = provenance_overlay_path(split_dir)
    if not path.is_file():
        return {}
    with open(path, "r", encoding="utf-8") as fp:
        overlay = json.load(fp)
    if overlay.get("schema_version") != 1:
        raise ValueError(f"Unsupported provenance overlay schema: {path}")
    return {entry["path"]: entry for entry in overlay.get("entries", [])}


def apply_provenance_overlay(
    trace: Dict[str, Any], split_dir: Path, trace_path: Path,
    overlay: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Correct effective provenance without modifying a frozen raw trace.

    Applies only on an exact path/session/source/legacy-flag match, so an
    overlay can never relabel an unrelated or real trace.
    """
    entries = load_provenance_overlay(split_dir) if overlay is None else overlay
    try:
        rel = trace_path.resolve().relative_to(split_dir.resolve()).as_posix()
    except ValueError:
        return trace
    entry = entries.get(rel)
    if not entry:
        return trace
    if (
        entry.get("session_id") != trace.get("session_id")
        or entry.get("raw_is_synthetic") is not trace.get("is_synthetic")
        or classify_data_source(trace.get("data_source")) != "synthetic"
        or entry.get("is_synthetic") is not True
    ):
        return trace
    corrected = dict(trace)
    corrected["_raw_is_synthetic"] = trace.get("is_synthetic")
    corrected["is_synthetic"] = True
    corrected["subtype"] = entry.get("subtype") or extract_subtype(trace)
    corrected["_provenance_overlay"] = "schema_version=1"
    return corrected


def load_traces_from_dir(split_dir: Path) -> List[Dict[str, Any]]:
    """Loads all session JSON traces from class subdirectories (or recursive JSON traces)."""
    if not split_dir.exists():
        return []
    overlay = load_provenance_overlay(split_dir)

    traces: List[Dict[str, Any]] = []
    seen_paths = set()

    for cls_dir_name in CLASS_DIRS:
        cls_dir = split_dir / cls_dir_name
        if not cls_dir.exists():
            continue
        for f in sorted(cls_dir.glob("*.json")):
            seen_paths.add(f.resolve())
            with open(f, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            data = apply_provenance_overlay(data, split_dir, f, overlay)
            data.setdefault("_source_path", str(f))
            traces.append(data)

    # Also support flat/arbitrary subdirectories if class folders weren't used
    if not traces:
        for f in sorted(split_dir.rglob("*.json")):
            if f.name in ("metadata.json", FROZEN_MANIFEST_NAME, "manifest.json"):
                continue
            if f.resolve() in seen_paths:
                continue
            with open(f, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            if isinstance(data, dict) and "session_id" in data:
                data = apply_provenance_overlay(data, split_dir, f, overlay)
                data.setdefault("_source_path", str(f))
                traces.append(data)

    return traces


def _iter_trace_files(root_dir: Path) -> List[Path]:
    files: List[Path] = []
    for f in sorted(root_dir.rglob("*.json")):
        if f.name == FROZEN_MANIFEST_NAME:
            continue
        files.append(f)
    return files


def freeze_test_directory(test_dir: Path = TEST_DIR) -> Path:
    """
    Writes FROZEN_MANIFEST.json with SHA-256 checksums for every JSON file in `test_dir`
    and marks trace files read-only. Refuses to overwrite an already-frozen manifest.
    """
    manifest_path = test_dir / FROZEN_MANIFEST_NAME
    if manifest_path.exists():
        raise FrozenTestViolationError(
            f"Frozen test manifest already exists at {manifest_path}. "
            "Frozen test set is immutable and cannot be re-frozen or overwritten."
        )

    files = _iter_trace_files(test_dir)
    if not files:
        raise FileNotFoundError(f"No files found to freeze in {test_dir}")

    checksums: Dict[str, Dict[str, Any]] = {}
    for f in files:
        rel = f.relative_to(test_dir).as_posix()
        checksums[rel] = {
            "sha256": sha256_file(f),
            "bytes": canonical_file_size(f),
        }

    manifest = {
        "schema_version": "1.1",
        "hash_normalization": "lf",
        "frozen": True,
        "file_count": len(checksums),
        "files": checksums,
    }
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as fp:
        json.dump(manifest, fp, indent=2, sort_keys=True)

    # Mark frozen trace files and manifest read-only at OS level
    for f in files + [manifest_path]:
        try:
            os.chmod(f, stat.S_IREAD)
        except OSError:
            pass

    return manifest_path


def verify_frozen_manifest(test_dir: Path = TEST_DIR) -> Dict[str, Any]:
    """
    Verifies that every file in `test_dir` matches FROZEN_MANIFEST.json byte-for-byte
    and no files were added, removed, or modified.
    """
    manifest_path = test_dir / FROZEN_MANIFEST_NAME
    if not manifest_path.exists():
        raise FrozenTestViolationError(f"Missing {FROZEN_MANIFEST_NAME} in {test_dir}")

    with open(manifest_path, "r", encoding="utf-8") as fp:
        manifest = json.load(fp)

    expected: Dict[str, Dict[str, Any]] = manifest.get("files", {})
    actual_files = {
        f.relative_to(test_dir).as_posix(): f
        for f in _iter_trace_files(test_dir)
    }

    missing = sorted(set(expected.keys()) - set(actual_files.keys()))
    extra = sorted(set(actual_files.keys()) - set(expected.keys()))
    modified: List[str] = []

    for rel, path in actual_files.items():
        if rel not in expected:
            continue
        if sha256_file(path) != expected[rel]["sha256"]:
            modified.append(rel)

    if missing or extra or modified:
        raise FrozenTestViolationError(
            f"Frozen test integrity check failed in {test_dir}: "
            f"missing={len(missing)}, extra={len(extra)}, modified={len(modified)} "
            f"(examples: {missing[:3] + extra[:3] + modified[:3]})"
        )

    return {
        "verified": True,
        "test_dir": str(test_dir),
        "file_count": len(expected),
    }


def split_traces_by_visitor_stratified(
    traces: List[Dict[str, Any]],
    dev_ratio: float = 0.5,
    seed: int = 202610,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Splits traces into (dev_traces, test_traces) grouped by visitor_id and
    stratified by (ground_truth_label, subtype, task) so no visitor spans splits
    and both splits keep matching subtype/task proportions.
    """
    rng = random.Random(seed)
    visitor_groups: Dict[str, List[Dict[str, Any]]] = {}
    for tr in traces:
        vid = str(tr.get("visitor_id") or tr.get("session_id"))
        visitor_groups.setdefault(vid, []).append(tr)

    strata: Dict[Tuple[str, str, str], List[str]] = {}
    for vid, items in sorted(visitor_groups.items()):
        rep = items[0]
        lbl = normalize_class_label(rep.get("ground_truth_label") or rep.get("label"))
        st = extract_subtype(rep)
        task = str(rep.get("task") or "general")
        strata.setdefault((lbl, st, task), []).append(vid)

    dev_visitors = set()
    test_visitors = set()

    # Alternate rounding bias across strata so total dev/test counts stay balanced
    remainder_flip = 0
    for key in sorted(strata.keys()):
        vids = list(strata[key])
        rng.shuffle(vids)
        exact = len(vids) * dev_ratio
        n_dev = int(exact)
        if exact - n_dev >= 0.5:
            if remainder_flip % 2 == 0:
                n_dev += 1
            remainder_flip += 1
        if len(vids) >= 2:
            n_dev = max(1, min(len(vids) - 1, n_dev))
        for vid in vids[:n_dev]:
            dev_visitors.add(vid)
        for vid in vids[n_dev:]:
            test_visitors.add(vid)

    dev_traces: List[Dict[str, Any]] = []
    test_traces: List[Dict[str, Any]] = []
    for vid, items in sorted(visitor_groups.items()):
        target = dev_traces if vid in dev_visitors else test_traces
        for item in items:
            clean = {k: v for k, v in item.items() if k != "_source_path"}
            target.append(clean)

    return dev_traces, test_traces
