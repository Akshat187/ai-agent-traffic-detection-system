import hashlib
import io
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import download_and_train, download_external_data

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "data" / "external_manifest.json"


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()
        return False


def test_external_data_untracked_and_gitignored():
    tracked = subprocess.check_output(
        ["git", "ls-files", "data/external"], cwd=ROOT, text=True
    ).strip()
    assert tracked == ""

    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "data/external/" in gitignore.splitlines()

    proc = subprocess.run(
        ["git", "check-ignore", "data/external/balabit_human/sample.csv"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0


def test_external_manifest_schema_and_entries():
    manifest = download_external_data.load_manifest(MANIFEST_PATH)
    assert manifest["schema_version"] == 1
    assert manifest["file_count"] == 19
    assert len(manifest["files"]) == 19
    assert manifest["total_bytes"] == sum(e["bytes"] for e in manifest["files"])
    assert manifest["line_endings"] == "lf"

    paths = [e["path"] for e in manifest["files"]]
    assert len(paths) == len(set(paths))
    balabit_paths = [p for p in paths if p.startswith("data/external/balabit_human/")]
    assert len(balabit_paths) == len(download_and_train.BALABIT_SESSIONS)
    assert "data/external/huggingface/keystroke_processed.csv" in paths
    assert "data/external/huggingface/lumos_web_agent_plan_iterative.jsonl" in paths


def test_validate_manifest_entry_rejects_bad_urls_and_traversal():
    valid = {
        "path": "data/external/huggingface/test.csv",
        "url": "https://huggingface.co/datasets/org/repo/resolve/main/test.csv",
        "bytes": 10,
        "sha256": "a" * 64,
    }
    download_external_data.validate_manifest_entry(valid)

    for bad_updates in (
        {"path": "data/real/test/escape.json"},
        {"path": "data/external/../escape.csv"},
        {"path": "data/external\\balabit_human\\x.csv"},
        {"url": "http://huggingface.co/file.csv"},
        {"url": "https://evil.example/file.csv"},
        {"url": "file:///etc/passwd"},
        {"bytes": 0},
        {"bytes": True},
        {"max_bytes": 5},
        {"sha256": "not-a-hash"},
    ):
        candidate = dict(valid, **bad_updates)
        with pytest.raises(ValueError):
            download_external_data.validate_manifest_entry(candidate)


def test_download_verify_and_checksum_mismatch_handling(tmp_path: Path):
    payload = b"col1,col2\n1,2\n"
    full_payload = payload + b"3,4\n"
    entry = {
        "path": "data/external/huggingface/sample.csv",
        "source": "huggingface_keystroke_processed",
        "url": "https://huggingface.co/datasets/example/sample.csv",
        "bytes": len(payload),
        "max_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(
        json.dumps({"schema_version": 1, "file_count": 1, "files": [entry]}),
        encoding="utf-8",
    )

    # Missing file fails --verify.
    assert download_external_data.sync_external_data(
        manifest_path=manifest_file, dest_root=tmp_path, verify_only=True
    ) == 1

    # Mocked HTTP response returns more than max_bytes; downloader truncates cleanly and verifies.
    seen_headers = {}

    def fake_urlopen(req, timeout=30):
        seen_headers.update(dict(req.header_items()))
        return _FakeResponse(full_payload)

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        assert download_external_data.sync_external_data(
            manifest_path=manifest_file, dest_root=tmp_path
        ) == 0

    assert seen_headers.get("Range") == f"bytes=0-{len(payload) - 1}"
    target = tmp_path / entry["path"]
    assert target.read_bytes() == payload
    assert download_external_data.sync_external_data(
        manifest_path=manifest_file, dest_root=tmp_path, verify_only=True
    ) == 0

    # Tampered CRLF file is rejected with explicit hint, never accepted silently.
    target.write_bytes(payload.replace(b"\n", b"\r\n"))
    ok, msg = download_external_data.verify_entry(entry, dest_root=tmp_path)
    assert ok is False
    assert "crlf_mismatch" in msg

    # Checksum mismatch during forced download deletes temp file and preserves exit code 1.
    target.unlink()
    with patch("urllib.request.urlopen", return_value=_FakeResponse(b"corrupt-data!!")):
        assert download_external_data.sync_external_data(
            manifest_path=manifest_file, dest_root=tmp_path, force=True
        ) == 1
    assert not target.exists()
    assert not (target.parent / f".{target.name}.part").exists()


def test_download_and_train_skips_missing_without_network(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(download_and_train, "BASE_DIR", tmp_path)
    monkeypatch.setattr(download_and_train, "BALABIT_DIR", tmp_path / "data/external/balabit_human")
    monkeypatch.setattr(download_and_train, "HF_DATA_DIR", tmp_path / "data/external/huggingface")

    with patch("urllib.request.urlopen", side_effect=AssertionError("network must not be called")):
        assert download_and_train.download_balabit_human_data(allow_download=False) == []
        assert download_and_train.download_huggingface_keystrokes(allow_download=False) == []
        assert download_and_train.download_huggingface_web_agent_traces(allow_download=False) == []
