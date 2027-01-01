"""Real-trace collection status: unique counts (no raw double-count), trust gating, and overlap reporting."""
import json

from scripts.collection_status import TARGETS, count_real_traces


def _write(path, label, *, synthetic=False, session_id=None, visitor_id=None, label_trust="VERIFIED"):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "session_id": session_id or path.stem,
        "visitor_id": visitor_id or f"vis_{session_id or path.stem}",
        "ground_truth_label": label,
        "is_synthetic": synthetic,
        "label_provenance": "test",
    }
    if label_trust is not None:
        payload["label_trust"] = label_trust
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_counts_real_only_by_split_and_class_without_raw_double_count(tmp_path):
    _write(tmp_path / "dev" / "human" / "h1.json", "HUMAN", session_id="sid_h1", visitor_id="vis_1")
    _write(tmp_path / "dev" / "agentic_ai" / "a1.json", "AGENTIC_AI", session_id="sid_a1", visitor_id="vis_2")
    _write(tmp_path / "test" / "traditional_automation" / "b1.json", "TRADITIONAL_AUTOMATION", session_id="sid_b1", visitor_id="vis_3")
    # Distinct raw trace counts; copy of sid_h1 in raw MUST NOT double-count totals
    _write(tmp_path / "raw" / "h2.json", "HUMAN", session_id="sid_h2", visitor_id="vis_4")
    _write(tmp_path / "raw" / "h1_mirror.json", "HUMAN", session_id="sid_h1", visitor_id="vis_1")
    # Untrusted real trace counts in unique totals, NOT in qualifying_totals
    _write(tmp_path / "dev" / "human" / "h_untrusted.json", "HUMAN", session_id="sid_hu", visitor_id="vis_5", label_trust=None)
    # Synthetic, metadata/frozen manifests, and unreadable files never inflate real counts
    _write(tmp_path / "dev" / "human" / "fake.json", "HUMAN", synthetic=True)
    _write(tmp_path / "dev" / "human" / "metadata.json", "HUMAN")
    _write(tmp_path / "test" / "FROZEN_MANIFEST.json", "HUMAN")
    (tmp_path / "dev" / "broken.json").write_text("not json", encoding="utf-8")

    status = count_real_traces(tmp_path)
    assert status["totals"] == {"HUMAN": 3, "AGENTIC_AI": 1, "TRADITIONAL_AUTOMATION": 1}
    assert status["unique_totals"] == status["totals"]
    assert status["qualifying_totals"] == {"HUMAN": 2, "AGENTIC_AI": 1, "TRADITIONAL_AUTOMATION": 1}
    assert status["untrusted_label_count"] == 1
    assert status["counts"]["dev"] == {"HUMAN": 2, "AGENTIC_AI": 1}
    assert status["counts"]["test"] == {"TRADITIONAL_AUTOMATION": 1}
    assert status["counts"]["raw"] == {"HUMAN": 2}
    assert status["duplicate_files_across_splits"] == 1
    assert status["dev_test_session_overlap"] == 0
    assert status["dev_test_visitor_overlap"] == 0
    assert status["synthetic_ignored"] == 1
    assert status["unlabeled_or_unreadable"] == 1
    assert status["remaining"]["HUMAN"] == TARGETS["HUMAN"] - 3
    assert status["qualifying_remaining"]["HUMAN"] == TARGETS["HUMAN"] - 2


def test_detects_dev_test_session_and_visitor_overlap(tmp_path):
    _write(tmp_path / "dev" / "human" / "d1.json", "HUMAN", session_id="shared_sid", visitor_id="shared_vis")
    _write(tmp_path / "test" / "human" / "t1.json", "HUMAN", session_id="shared_sid", visitor_id="shared_vis")
    status = count_real_traces(tmp_path)
    assert status["totals"]["HUMAN"] == 1
    assert status["duplicate_files_across_splits"] == 1
    assert status["dev_test_session_overlap"] == 1
    assert status["dev_test_visitor_overlap"] == 1


def test_current_repo_real_cohort_is_automation_only_no_double_count():
    # Honest current state: 0 real HUMAN / AGENTIC_AI, 61 unique bot traces (dev 46 + test 15).
    # data/real/raw mirrors are mostly gitignored (raw=1 on clean CI checkouts, raw=61 locally),
    # so assert checkout-independent dedup invariants instead of a hardcoded raw file count.
    status = count_real_traces()
    assert status["totals"] == {"HUMAN": 0, "AGENTIC_AI": 0, "TRADITIONAL_AUTOMATION": 61}
    assert status["counts"]["dev"] == {"TRADITIONAL_AUTOMATION": 46}
    assert status["counts"]["test"] == {"TRADITIONAL_AUTOMATION": 15}
    raw_counts = status["counts"]["raw"]
    assert set(raw_counts.keys()) <= {"TRADITIONAL_AUTOMATION"}
    raw_bot = raw_counts.get("TRADITIONAL_AUTOMATION", 0)
    assert 0 <= raw_bot <= 61
    assert status["duplicate_files_across_splits"] == raw_bot
    assert (
        status["totals"]["TRADITIONAL_AUTOMATION"]
        == status["counts"]["dev"]["TRADITIONAL_AUTOMATION"] + status["counts"]["test"]["TRADITIONAL_AUTOMATION"]
    )
    assert status["dev_test_session_overlap"] == 0
    assert status["dev_test_visitor_overlap"] == 0
    assert status["qualifying_totals"] == {"HUMAN": 0, "AGENTIC_AI": 0, "TRADITIONAL_AUTOMATION": 0}
    assert status["untrusted_label_count"] == 61
