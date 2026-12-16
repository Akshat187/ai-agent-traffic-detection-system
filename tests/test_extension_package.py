import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "extension"
EXPECTED_ID = "pniljcaakjijdlipnbbfcnbcmlnlgcoa"


def test_manifest_pins_stable_extension_id():
    manifest = json.loads((EXT / "manifest.json").read_text())
    assert manifest["manifest_version"] == 3
    assert manifest["name"].startswith("SentinelTrace")
    der = base64.b64decode(manifest["key"])
    digest = hashlib.sha256(der).digest()[:16]
    ext_id = "".join(
        chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 15)) for b in digest
    )
    assert ext_id == EXPECTED_ID


def test_readme_documents_railway_origin_and_install():
    readme = (EXT / "README.md").read_text()
    assert f"EXTENSION_ALLOWED_ORIGINS=chrome-extension://{EXPECTED_ID}" in readme
    assert "Load unpacked" in readme
    assert "WebSense" not in readme


def test_extension_files_exist_and_no_websense_branding():
    for name in ("background.js", "content.js", "popup.js", "popup.html"):
        text = (EXT / name).read_text()
        assert "WebSense" not in text, name
    for size in (16, 48, 128):
        assert (EXT / "icons" / f"icon-{size}.png").exists()
