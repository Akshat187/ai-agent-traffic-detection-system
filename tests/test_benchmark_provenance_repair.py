"""Benchmarks provenance repair (17 Dec 2026 dedicated data PR).

The 600 simulator-generated traces in data/benchmarks carried
is_synthetic=False and no subtype. The repair set is_synthetic=True and
derived subtype from the recorded data_source (benchmark_<subtype>) —
never guessed, no trace content invented. Frozen data/test was
deliberately not touched and still carries the legacy defect.
"""
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent


def _traces(split):
    return [json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((BASE / "data" / split).rglob("*.json"))
            if p.name not in ("metadata.json", "FROZEN_MANIFEST.json")]


def test_benchmarks_provenance_repaired():
    traces = _traces("benchmarks")
    assert len(traces) == 600
    for trace in traces:
        assert trace["is_synthetic"] is True
        source = trace["data_source"]
        assert source.startswith("benchmark_")
        assert trace["subtype"] == source[len("benchmark_"):]


def test_benchmarks_repair_is_idempotent():
    from scripts.repair_dataset_provenance import repair_split
    report = repair_split(BASE / "data" / "benchmarks", apply=False)
    assert report == {"split": "benchmarks", "scanned": 600,
                      "would_change": 0}


def test_frozen_test_split_untouched_legacy_state():
    traces = _traces("test")
    assert len(traces) == 300
    # Frozen split keeps the legacy defect until an owner decision
    # regenerates FROZEN_MANIFEST.json; this PR must not rewrite it.
    assert all(t["is_synthetic"] is False for t in traces)
    assert all(not t.get("subtype") for t in traces)
