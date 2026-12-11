"""Phase 6: dataset-quality tooling and honest evaluation intervals."""
import json
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from packages.detection.dataset_splits import wilson_interval
from scripts.validate_dataset import validate_splits


def _trace(sid, label="HUMAN", synthetic=True, subtype="organic_mouse"):
    return {
        "session_id": sid, "visitor_id": f"vis_{sid}", "task": "travel",
        "start_time": 1000, "end_time": 2000, "duration_ms": 1000,
        "ground_truth_label": label, "subtype": subtype,
        "is_synthetic": synthetic,
        "data_source": "synthetic_benchmark_organic_mouse" if synthetic else "real_capture",
        "browser_signals": {"platform": "Win32", "user_agent": "Mozilla/5.0 (Windows NT 10.0)"},
        "mouse_events": [{"x": 1, "y": 2, "t": 0, "type": "move"}],
        "keyboard_events": [], "scroll_events": [], "click_events": [], "task_actions": [],
    }


def _write(root, split, traces):
    d = root / split / "human"
    d.mkdir(parents=True)
    for i, t in enumerate(traces):
        (d / f"t{i}.json").write_text(json.dumps(t))


def test_wilson_interval_small_real_sets():
    lo, hi = wilson_interval(43, 46)
    assert round(lo, 3) == 0.825 and round(hi, 3) == 0.978
    lo, hi = wilson_interval(14, 15)
    assert round(lo, 3) == 0.702 and round(hi, 3) == 0.988
    assert wilson_interval(0, 0) == (0.0, 1.0)


def test_validator_flags_overlap_and_provenance(tmp_path):
    bad = _trace("b", synthetic=False)
    bad["data_source"] = "synthetic_benchmark_organic_mouse"
    _write(tmp_path, "dev", [_trace("a"), bad])
    _write(tmp_path, "test", [_trace("a")])
    report = validate_splits(tmp_path, ["dev", "test"])
    assert report["overlaps"]["dev-test"]["session"] == 1
    assert report["overlaps"]["dev-test"]["events"] == 1
    assert report["splits"]["dev"]["provenance_errors"] == 1
    assert report["ok"] is False


def test_validator_clean_splits_pass(tmp_path):
    _write(tmp_path, "dev", [_trace("a")])
    t = _trace("b"); t["mouse_events"] = [{"x": 9, "y": 9, "t": 5, "type": "move"}]
    _write(tmp_path, "test", [t])
    report = validate_splits(tmp_path, ["dev", "test"])
    assert report["ok"] is True
    assert report["splits"]["dev"]["classes"] == {"HUMAN": 1}


def test_check_scripts_do_not_crash_without_db(tmp_path):
    # Fresh clone has no sessions table; scripts must report, not traceback,
    # and check_leakage must still run its disk-split audit.
    env = {"PATH": "/usr/bin:/bin", "DATABASE_URL": f"sqlite:///{tmp_path}/empty.db",
           "PYTHONPATH": str(BASE)}
    for script in ("check_leakage.py", "check_balance.py"):
        r = subprocess.run([sys.executable, f"scripts/{script}", "--quiet"],
                           cwd=BASE, env=env, capture_output=True, text=True, timeout=300)
        assert "Traceback" not in r.stderr, (script, r.stderr[-2000:])
        assert r.returncode in (0, 1), (script, r.returncode, r.stdout, r.stderr)
