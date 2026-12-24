"""Phase 6: dataset-quality tooling and honest evaluation intervals."""
import json
import os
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


def _run_check_script(script, database_url, *extra):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "DATABASE_URL": database_url, "PYTHONPATH": str(BASE)}
    # Windows Python needs SYSTEMROOT to initialise sockets (WinError 10106).
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    return subprocess.run([sys.executable, f"scripts/{script}", *extra],
                          cwd=BASE, env=env, capture_output=True, text=True,
                          timeout=300)


def test_check_scripts_fresh_clone_disk_verdicts(tmp_path):
    # Fresh clone has no sessions table; scripts must report, not traceback.
    # Disk leakage audit passes on current data; disk balance FAILs because
    # the real splits are automation-only (missing HUMAN/AGENTIC_AI), and
    # --quiet must suppress the balance table in the fallback path too.
    empty = f"sqlite:///{tmp_path}/empty.db"
    r = _run_check_script("check_leakage.py", empty, "--quiet")
    assert "Traceback" not in r.stderr, r.stderr[-2000:]
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "PASS: Insufficient DB data; disk-split audit passed." in r.stdout

    r = _run_check_script("check_balance.py", empty, "--quiet")
    assert "Traceback" not in r.stderr, r.stderr[-2000:]
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "FAIL" in r.stdout and "PASS" not in r.stdout
    assert "DISK SPLIT BALANCE" not in r.stdout
    assert "subtypes (" not in r.stdout


def test_check_scripts_db_error_and_single_class_fail(tmp_path):
    import sqlite3
    # A DB error that is not a fresh clone must not be swallowed into PASS.
    bad_url = "sqlite:////nonexistent-dir-xyz/db.sqlite"
    for script in ("check_leakage.py", "check_balance.py"):
        r = _run_check_script(script, bad_url, "--quiet")
        assert "Traceback" not in r.stderr, (script, r.stderr[-2000:])
        assert r.returncode == 1, (script, r.stdout, r.stderr)
        assert "FAIL" in r.stdout and "PASS:" not in r.stdout, (script, r.stdout)

    # Single-class/single-task DB cannot PASS balance ratio 1.00.
    db = tmp_path / "single.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE sessions (id INTEGER PRIMARY KEY, "
                "ground_truth_label VARCHAR, task VARCHAR)")
    con.executemany(
        "INSERT INTO sessions (ground_truth_label, task) "
        "VALUES ('HUMAN', 'shopping')", [()] * 30)
    con.commit()
    con.close()
    r = _run_check_script("check_balance.py", f"sqlite:///{db}", "--quiet")
    assert "Traceback" not in r.stderr, r.stderr[-2000:]
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "missing classes" in r.stdout and "PASS" not in r.stdout


def _write_full(root, dev_trace):
    """All five default splits, clean except dev_trace; unique events/ids."""
    for i, split in enumerate(
            ["benchmarks", "dev", "test", "real/dev", "real/test"]):
        t = _trace(f"s{i}")
        t["mouse_events"] = [{"x": i + 1, "y": 2, "t": 0, "type": "move"}]
        if split.startswith("real/"):
            t.update(is_synthetic=False, data_source="real_capture",
                     subtype="playwright_vanilla")
        if split == "dev":
            t = dict(dev_trace)
            if t.get("mouse_events") == [{"x": 1, "y": 2, "t": 0, "type": "move"}]:
                t["mouse_events"] = [{"x": 777, "y": 2, "t": 0, "type": "move"}]
        _write(root, split, [t])


def test_validator_rejects_empty_and_defective_splits(tmp_path):
    # Empty data dir: every split missing -> error, never OK.
    report = validate_splits(tmp_path / "empty",
                             ["benchmarks", "dev", "test", "real/dev", "real/test"])
    assert report["ok"] is False and report["errors"]

    defects = {
        "anomalies": _trace("d") | {
            "duration_ms": 99999,
            "browser_signals": {"platform": "MacIntel", "user_agent": "Windows"},
            "mouse_events": [{"x": 1, "y": 2, "t": 5}, {"x": 1, "y": 2, "t": -1}]},
        "bad_label": _trace("d", label="ALIEN"),
        "missing_subtype": {k: v for k, v in _trace("d").items()
                            if k != "subtype"},
        # Provenance evasion, both directions and by renaming:
        "simulator_renamed": _trace("d", synthetic=False,
                                    subtype="organic_mouse") | {
                                        "data_source": "simulator_v2"},
        "string_flag": _trace("d") | {"is_synthetic": "false"},
        "real_marked_synthetic": _trace("d") | {"data_source": "real_capture"},
        "unknown_source": _trace("d") | {"data_source": "mystery_source"},
        "missing_source": {k: v for k, v in _trace("d").items()
                           if k != "data_source"},
        "malformed_duration": _trace("d") | {"duration_ms": "long"},
        "malformed_events": _trace("d") | {"mouse_events": "oops"},
        "malformed_event_item": _trace("d") | {"mouse_events": [{"t": "soon"}, 42]},
    }
    for name, trace in defects.items():
        root = tmp_path / name
        _write_full(root, trace)
        report = validate_splits(
            root, ["benchmarks", "dev", "test", "real/dev", "real/test"])
        assert report["ok"] is False, (name, report)
        assert report["errors"], name

    clean = tmp_path / "clean"
    _write_full(clean, _trace("d"))
    report = validate_splits(
        clean, ["benchmarks", "dev", "test", "real/dev", "real/test"])
    assert report["ok"] is True and not report["errors"] \
        and not report["warnings"], report


def test_validator_malformed_files_report_not_crash(tmp_path):
    for name, raw in (("corrupt", "{not json"), ("list", "[1, 2]")):
        root = tmp_path / name
        _write_full(root, _trace("d"))
        (root / "dev" / "human" / "raw.json").write_text(raw)
        report = validate_splits(
            root, ["benchmarks", "dev", "test", "real/dev", "real/test"])
        assert report["ok"] is False, name
        assert report["splits"]["dev"]["load_errors"], name


def test_validator_expected_overlap_is_warning_any_order(tmp_path):
    same = _trace("same")
    _write(tmp_path, "benchmarks", [same])
    _write(tmp_path, "test", [dict(same)])
    for order in (["benchmarks", "test"], ["test", "benchmarks"]):
        report = validate_splits(tmp_path, order)
        assert report["ok"] is True, report
        assert report["warnings"] and not report["errors"], report


def test_benchmark_report_template_stays_honest(tmp_path):
    from scripts.benchmark_evaluation import generate_markdown_report
    per_class = {c: {"precision": 1.0, "recall": 1.0, "f1": 1.0, "support": 1}
                 for c in ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI")}
    out = tmp_path / "BENCHMARK.md"
    generate_markdown_report(
        total=3, accuracy=1.0, ml_accuracy=1.0, macro_f1=1.0, ece=0.0,
        brier=0.0, lat_mean=1.0, lat_p95=2.0, per_class=per_class,
        confusion=[[1, 0, 0], [0, 1, 0], [0, 0, 1]],
        profile_results={"organic_mouse": [
            {"true": "HUMAN", "correct": True, "signals": []}]},
        threshold_acc={}, conflicts=0,
        provenance_label="Synthetic Simulator Benchmark",
        synth_count=3, real_count=0, md_path=out, split="dev")
    for text in (out.read_text(), (BASE / "docs" / "BENCHMARK.md").read_text()):
        for false_claim in ("all synthetic traces are strictly marked",
                            "analyst-reviewed", "Zero-Leakage",
                            "Held-out untouched", "zero leakage"):
            assert false_claim not in text, false_claim
        assert "No verified real-human traces exist yet" in text
        assert "frozen `data/test/` traces" in text
        assert "benchmarks provenance repaired" in text


def test_disk_balance_missing_class_and_empty_fail():
    from scripts.check_balance import check_disk_split_balance
    balanced = [_trace(f"s{i}", label=c) for i, c in enumerate(
        ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"))]
    assert check_disk_split_balance(
        quiet=True, splits={"dev": balanced}) is True
    # Single-class split cannot pass, however even its ratio looks.
    assert check_disk_split_balance(
        quiet=True, splits={"dev": [_trace("a")] * 30}) is False
    assert check_disk_split_balance(
        quiet=True, splits={"dev": []}) is False
    assert check_disk_split_balance(
        quiet=True, splits={"dev": balanced + [_trace("x", label="ALIEN")]},
    ) is False


def test_disk_leakage_all_pairs_empty_and_benchmarks_vs_train():
    from packages.core.features import extract_all_features
    from packages.detection.ml_classifier import BehavioralClassifier
    from scripts.check_leakage import check_disk_split_leakage

    def splits():
        out = {}
        for i, name in enumerate(
                ["benchmarks", "dev", "test", "real_dev", "real_test"]):
            t = _trace(f"s{i}")
            t["mouse_events"] = [{"x": i + 1, "y": 2, "t": 0, "type": "move"}]
            if name.startswith("real"):
                t.update(is_synthetic=False, data_source="real_capture",
                         subtype="playwright_vanilla")
            out[name] = [t]
        return out

    dummy_train = [([0.0] * 50, "HUMAN", "train_visitor")]
    assert check_disk_split_leakage(
        quiet=True, splits=splits(), train_samples=dummy_train) is True

    # benchmarks<->test overlap is expected by construction (reported as
    # NOTE), not a failure and not independent-holdout evidence.
    s = splits()
    s["test"] = [dict(s["benchmarks"][0])]
    assert check_disk_split_leakage(
        quiet=True, splits=s, train_samples=dummy_train) is True

    # Previously unaudited pair: dev vs real_test.
    s = splits()
    s["real_test"][0]["session_id"] = s["dev"][0]["session_id"]
    s["real_test"][0]["visitor_id"] = s["dev"][0]["visitor_id"]
    assert check_disk_split_leakage(
        quiet=True, splits=s, train_samples=dummy_train) is False

    # Empty split fails instead of being silently skipped.
    s = splits()
    s["real_dev"] = []
    assert check_disk_split_leakage(
        quiet=True, splits=s, train_samples=dummy_train) is False

    # Benchmarks split is audited against the training corpus.
    s = splits()
    vec = BehavioralClassifier().extract_feature_vector(
        extract_all_features(s["benchmarks"][0]))
    assert check_disk_split_leakage(
        quiet=True, splits=s,
        train_samples=[(vec, "HUMAN", "train_visitor")]) is False
