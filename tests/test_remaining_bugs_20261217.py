"""Remaining-bug fixes 17 Dec 2026: Windows spool, SDK version,
verify-email ownership options, docs drift."""
import os
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_spool_fallback_on_windows_filenotfound(tmp_path, monkeypatch):
    """Windows raises FileNotFoundError when a file blocks the spool path."""
    from apps.api.routes.ws import ConnectionManager

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    real_makedirs = os.makedirs

    def windows_makedirs(path, exist_ok=False):
        if str(blocker) in str(path):
            raise FileNotFoundError(2, "No such file or directory", str(path))
        return real_makedirs(path, exist_ok=exist_ok)

    monkeypatch.setattr(os, "makedirs", windows_makedirs)
    mgr = ConnectionManager(worker_id="win-test", spool_dir=str(blocker / "spool"))
    assert mgr._spool_fallback is True
    assert mgr._spool_write_healthy is True
    assert mgr.is_persistent_spool_configured() is False


def test_sdk_version_single_source():
    js = (ROOT / "apps/web/public/sentinel.js").read_text()
    versions = set(re.findall(r"1\.4\.\d+", js))
    assert versions == {"1.4.1"}, versions
    assert "const SDK_VERSION = '1.4.1';" in js
    assert "sdk_version: 'sentinel-' + SDK_VERSION" in js
    assert "version: SDK_VERSION" in js


def test_verify_email_shows_all_ownership_methods():
    html = (ROOT / "apps/web/templates/verify_email.html").read_text()
    for element_id in ("ownership-dns-name", "ownership-dns-value",
                       "ownership-file-url", "ownership-file-value",
                       "ownership-meta-tag"):
        assert f'id="{element_id}"' in html
    for field in ("data.ownership_file_url", "data.ownership_file_value",
                  "data.ownership_meta_tag"):
        assert field in html
    assert "choose any one" in html


def test_docs_match_code():
    api = (ROOT / "docs" / "API.md").read_text()
    readme = (ROOT / "README.md").read_text()
    ack = [line for line in api.splitlines() if "/acknowledge" in line]
    assert ack and "system.health.write" in ack[0]
    assert "Bearer st_live_" in readme
    assert "Bearer ws_live_" not in readme
    assert "`api_key` (`st_live_...`" in api
