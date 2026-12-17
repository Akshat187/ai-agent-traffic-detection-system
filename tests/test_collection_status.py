"""Real-trace collection status: synthetic never counts toward targets."""
import json

from scripts.collection_status import TARGETS, count_real_traces


def _write(path, label, synthetic=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "session_id": path.stem,
        "ground_truth_label": label,
        "is_synthetic": synthetic,
        "label_trust": "VERIFIED",
        "label_provenance": "test",
    }))


def test_counts_real_only_by_split_and_class(tmp_path):
    _write(tmp_path / "dev" / "human" / "h1.json", "HUMAN")
    _write(tmp_path / "dev" / "agentic_ai" / "a1.json", "AGENTIC_AI")
    _write(tmp_path / "test" / "traditional_automation" / "b1.json",
           "TRADITIONAL_AUTOMATION")
    _write(tmp_path / "raw" / "h2.json", "HUMAN")
    # Synthetic and unlabeled must never inflate the real cohort.
    _write(tmp_path / "dev" / "human" / "fake.json", "HUMAN", synthetic=True)
    _write(tmp_path / "dev" / "human" / "metadata.json", "HUMAN")
    (tmp_path / "dev" / "broken.json").write_text("not json")

    status = count_real_traces(tmp_path)
    assert status["totals"] == {
        "HUMAN": 2, "AGENTIC_AI": 1, "TRADITIONAL_AUTOMATION": 1}
    assert status["counts"]["dev"] == {"HUMAN": 1, "AGENTIC_AI": 1}
    assert status["synthetic_ignored"] == 1
    assert status["unlabeled_or_unreadable"] == 1
    assert status["remaining"]["HUMAN"] == TARGETS["HUMAN"] - 2


def test_current_repo_real_cohort_is_automation_only():
    # Honest current state: no real HUMAN / AGENTIC_AI traces yet. If this
    # starts failing because real traces were collected, update the plan.
    status = count_real_traces()
    assert status["totals"]["HUMAN"] == 0
    assert status["totals"]["AGENTIC_AI"] == 0
    assert status["totals"]["TRADITIONAL_AUTOMATION"] >= 61
