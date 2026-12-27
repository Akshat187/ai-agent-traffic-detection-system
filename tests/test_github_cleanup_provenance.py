import json
from pathlib import Path

from packages.detection.dataset_splits import (
    TEST_DIR,
    load_traces_from_dir,
    provenance_errors,
    sha256_file,
    verify_frozen_manifest,
)

ROOT = Path(__file__).resolve().parent.parent


def test_frozen_test_effective_provenance_overlay_preserves_raw_files():
    verify_frozen_manifest(TEST_DIR)
    overlay = json.loads(
        (ROOT / "data" / "test_provenance_overlay.json").read_text())
    assert overlay["schema_version"] == 1
    assert overlay["entry_count"] == 300
    for entry in overlay["entries"]:
        raw_path = TEST_DIR / entry["path"]
        raw = json.loads(raw_path.read_text())
        assert raw["is_synthetic"] is False
        assert "subtype" not in raw
        assert sha256_file(raw_path) == entry["raw_sha256"]

    traces = load_traces_from_dir(TEST_DIR)
    assert len(traces) == 300
    assert all(t["is_synthetic"] is True for t in traces)
    assert all(t["_raw_is_synthetic"] is False for t in traces)
    assert all(t["subtype"] for t in traces)
    assert all(not provenance_errors(t) for t in traces)
    verify_frozen_manifest(TEST_DIR)


def test_github_community_files_and_docs_layout():
    for rel in (
        "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md",
        ".github/pull_request_template.md",
        ".github/ISSUE_TEMPLATE/bug_report.md",
        ".github/ISSUE_TEMPLATE/feature_request.md",
        "docs/BENCHMARK.md", "docs/DATASET.md", "docs/ARCHITECTURE.md",
    ):
        assert (ROOT / rel).is_file(), rel
    readme = (ROOT / "README.md").read_text()
    assert "actions/workflows/ci.yml/badge.svg" in readme
    assert "Python-3.12" in readme
    assert readme.index("## Why SentinelTrace?") < readme.index("## Quick Start")
    assert readme.index("## Quick Start") < readme.index("## How It Works")
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    # PR CI runs via pull_request; docs/** and chore/** push triggers were
    # dropped because the GitHub App cannot push workflow files.
    assert "pull_request:" in ci
