"""
Tests for Dev/Test Split Isolation, Frozen Test Integrity, LOSO Harness,
and Consented Human Study Recording Flow.
"""

from pathlib import Path
import uuid
import pytest
from fastapi.testclient import TestClient

from packages.detection.dataset_splits import (
    BASE_DIR,
    DEV_DIR,
    TEST_DIR,
    FROZEN_MANIFEST_NAME,
    FrozenTestViolationError,
    assert_not_frozen_test,
    load_traces_from_dir,
    verify_frozen_manifest,
)
from packages.detection.engine import DecisionEngine


def test_frozen_test_set_exists_and_matches_manifest():
    manifest_path = TEST_DIR / FROZEN_MANIFEST_NAME
    assert manifest_path.exists(), "Frozen test manifest must exist in data/test/"
    status = verify_frozen_manifest(TEST_DIR)
    assert status["verified"] is True
    assert status["file_count"] >= 300


def test_frozen_manifest_handles_crlf_lf_consistently_and_detects_tampering(tmp_path):
    """Manifest verification must agree across LF/CRLF checkouts and still catch 1-byte tampering."""
    from packages.detection.dataset_splits import freeze_test_directory

    frozen_dir = tmp_path / "frozen_sample" / "human"
    frozen_dir.mkdir(parents=True)
    trace_file = frozen_dir / "sample.json"
    trace_file.write_bytes(b'{\n  "session_id": "s1"\n}\n')

    manifest_path = freeze_test_directory(tmp_path / "frozen_sample")
    assert verify_frozen_manifest(tmp_path / "frozen_sample")["verified"] is True

    # Simulate Windows CRLF checkout of identical trace content
    import os, stat
    rw_mode = stat.S_IREAD | stat.S_IWRITE
    os.chmod(trace_file, rw_mode)
    trace_file.write_bytes(b'{\r\n  "session_id": "s1"\r\n}\r\n')
    assert verify_frozen_manifest(tmp_path / "frozen_sample")["verified"] is True

    # Modifying actual content must immediately fail verification
    trace_file.write_bytes(b'{\n  "session_id": "s2"\n}\n')
    with pytest.raises(FrozenTestViolationError):
        verify_frozen_manifest(tmp_path / "frozen_sample")
    os.chmod(manifest_path, rw_mode)


def test_dev_and_test_splits_have_zero_visitor_or_session_overlap():
    dev_traces = load_traces_from_dir(DEV_DIR)
    test_traces = load_traces_from_dir(TEST_DIR)
    assert len(dev_traces) >= 150
    assert len(test_traces) >= 150

    dev_visitors = {str(t.get("visitor_id") or t.get("session_id")) for t in dev_traces}
    test_visitors = {str(t.get("visitor_id") or t.get("session_id")) for t in test_traces}
    assert not (dev_visitors & test_visitors), "Visitor ID leaked across dev/test split!"

    dev_sessions = {t["session_id"] for t in dev_traces}
    test_sessions = {t["session_id"] for t in test_traces}
    assert not (dev_sessions & test_sessions), "Session ID leaked across dev/test split!"


def test_training_and_tuning_scripts_never_reference_frozen_test_dir(monkeypatch):
    import ast
    import builtins

    with pytest.raises(FrozenTestViolationError):
        assert_not_frozen_test(TEST_DIR / "human" / "sample.json", action="write")

    forbidden_scripts = [
        BASE_DIR / "scripts" / "train_model.py",
        BASE_DIR / "scripts" / "retrain_model.py",
        BASE_DIR / "scripts" / "download_and_train.py",
        BASE_DIR / "scripts" / "tune_thresholds.py",
        BASE_DIR / "scripts" / "leave_one_subtype_out.py",
        BASE_DIR / "packages" / "detection" / "engine.py",
    ]
    for script_path in forbidden_scripts:
        tree = ast.parse(script_path.read_text(encoding="utf-8"))
        docstring_ids = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported = {alias.name for alias in node.names}
                assert not (imported & {"TEST_DIR", "REAL_TEST_DIR"}), (
                    f"Script {script_path} must not import TEST_DIR or REAL_TEST_DIR"
                )
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docstring_ids
            ):
                if "data/test" in node.value.replace("\\", "/") and "must not" not in node.value.lower():
                    raise AssertionError(f"Runtime string literal in {script_path} mentions data/test: {node.value!r}")

    # Runtime spy: ensure load_traces_from_dir / train_model never touch data/test/
    orig_open = builtins.open
    test_root = TEST_DIR.resolve()

    def guarded_open(file, *args, **kwargs):
        try:
            p = Path(file).resolve()
            if p == test_root or test_root in p.parents:
                raise AssertionError(f"Runtime access to frozen test file attempted: {p}")
        except Exception as exc:
            if isinstance(exc, AssertionError):
                raise
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    from scripts.train_model import load_labeled_dataset
    samples = load_labeled_dataset()
    assert len(samples) > 0


def test_leave_one_subtype_out_runs_on_dev():
    from scripts.leave_one_subtype_out import run_leave_one_subtype_out

    report = run_leave_one_subtype_out(subtypes=["evasive"], output_path=None, include_real_dev=False)
    assert report["evaluation_split"] == "dev"
    assert len(report["results"]) == 1
    res = report["results"][0]
    assert res["subtype"] == "evasive"
    assert res["true_class"] == "TRADITIONAL_AUTOMATION"
    assert "layer2_ml" in res and "full_engine" in res
    assert res["heldout_count"] >= 10


def test_consented_human_study_page_and_tagging_endpoint(client: TestClient):
    res_page = client.get("/visitor/study")
    assert res_page.status_code == 200
    assert "Informed Consent" in res_page.text
    assert "I Consent" in res_page.text

    from apps.api.config import settings
    sid = "st_study_" + uuid.uuid4().hex[:10]
    payload = {
        "session_id": sid,
        "site_id": settings.STUDY_SITE_ID,
        "visitor_id": "vis_study_human_01",
        "task": "shopping",
        "seq": 1,
        "final": True,
        "start_time": 1700000000000,
        "end_time": 1700000008000,
        "duration_ms": 8000,
        "active_duration_ms": 6000,
        "data_source": "realtime_sdk",
        "is_synthetic": False,
        "browser_signals": {"webdriver": False, "pointer_type": "mouse"},
        "mouse_events": [
            {"x": 100 + i * 8, "y": 150 + (i % 3) * 7, "t": 100 + i * 40, "type": "move"}
            for i in range(15)
        ],
        "keyboard_events": [
            {"t": 1200 + i * 180, "interval": 180 + (i % 4) * 55, "hold": 65 + i * 5, "is_paste": False}
            for i in range(6)
        ],
        "scroll_events": [],
        "click_events": [{"x": 220, "y": 170, "t": 900, "target_category": "button", "is_trusted": True}],
        "task_actions": [],
    }
    ingest = client.post("/api/v1/sessions", json=payload)
    assert ingest.status_code == 200

    # Declined consent must be rejected
    bad = client.post(f"/api/v1/sessions/{sid}/study-consent", json={"consent_granted": False})
    assert bad.status_code == 422

    # Granted consent tags HUMAN + real_human_consent with VERIFIED trust and server ConsentRecord
    ok = client.post(
        f"/api/v1/sessions/{sid}/study-consent",
        json={
            "consent_granted": True,
            "visitor_id": "vis_study_human_01",
            "consent_timestamp": "2026-11-28T18:00:00Z",
        },
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["ground_truth_label"] == "HUMAN"
    assert body["data_source"] == "real_human_consent"
    assert body["label_trust"] == "VERIFIED"
    assert body["label_provenance"] == "study_consent_verified"
    assert body["consent_recorded"] is True
    assert body["consent_id"] >= 1
    assert body["server_consented_at"]
    assert body["consent_form_version"] == settings.CONSENT_FORM_VERSION

    # Duplicate consent for the same session must be rejected cleanly with 409
    dup = client.post(
        f"/api/v1/sessions/{sid}/study-consent",
        json={"consent_granted": True, "visitor_id": "vis_study_human_01"},
    )
    assert dup.status_code == 409


def test_sentinel_sdk_records_is_trusted_and_guards_programmatic_input():
    sdk_src = (BASE_DIR / "apps" / "web" / "public" / "sentinel.js").read_text(encoding="utf-8")
    assert "is_trusted: Boolean(e.isTrusted)" in sdk_src
    assert "recentHumanKey" in sdk_src
    assert "is_programmatic" in sdk_src
    ext_src = (BASE_DIR / "extension" / "content.js").read_text(encoding="utf-8")
    assert "is_trusted: Boolean(e.isTrusted)" in ext_src
    assert "recentHumanKey" in ext_src
    assert "is_programmatic" in ext_src
