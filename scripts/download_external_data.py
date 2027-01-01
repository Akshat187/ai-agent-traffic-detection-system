"""
Checksum-verified downloader and verifier for SentinelTrace external datasets.

External datasets (~40 MB across Balabit Mouse Dynamics and Hugging Face) are
excluded from git and pinned by SHA-256 in ``data/external_manifest.json``.

Usage:
  python scripts/download_external_data.py              # download missing & verify all
  python scripts/download_external_data.py --verify     # verify existing files only
  python scripts/download_external_data.py --force      # re-download & verify all
  python scripts/download_external_data.py --source balabit_mouse_dynamics
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST_PATH = BASE_DIR / "data" / "external_manifest.json"
ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com", "huggingface.co"})
USER_AGENT = "SentinelTrace-ExternalData/1.0"
EXPECTED_PREFIX = "data/external/"


def load_manifest(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> Dict[str, Any]:
    """Loads and validates ``data/external_manifest.json``."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError(f"Unsupported manifest schema_version: {data.get('schema_version')!r}")
    files = data.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("Manifest 'files' must be a non-empty list.")
    for entry in files:
        validate_manifest_entry(entry)
    return data


def validate_manifest_entry(entry: Dict[str, Any]) -> None:
    """Validates path, URL scheme/host allowlist, size, and SHA-256 format."""
    rel = entry.get("path")
    if not isinstance(rel, str) or not rel.startswith(EXPECTED_PREFIX) or "\\" in rel:
        raise ValueError(f"Invalid external file path in manifest: {rel!r}")
    rel_parts = Path(rel).parts
    if ".." in rel_parts or Path(rel).is_absolute():
        raise ValueError(f"Path traversal rejected in manifest: {rel!r}")

    url = entry.get("url")
    if not isinstance(url, str):
        raise ValueError(f"Invalid URL in manifest for {rel}: {url!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_HOSTS:
        raise ValueError(f"Disallowed URL scheme/host in manifest for {rel}: {url!r}")

    expected_bytes = entry.get("bytes")
    if type(expected_bytes) is not int or expected_bytes <= 0:
        raise ValueError(f"Invalid byte count in manifest for {rel}: {expected_bytes!r}")

    max_bytes = entry.get("max_bytes")
    if max_bytes is not None and (type(max_bytes) is not int or max_bytes <= 0 or max_bytes < expected_bytes):
        raise ValueError(f"Invalid max_bytes in manifest for {rel}: {max_bytes!r}")

    sha = entry.get("sha256")
    if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise ValueError(f"Invalid sha256 digest in manifest for {rel}: {sha!r}")


def resolve_target_path(dest_root: Path, rel_path: str) -> Path:
    """Resolves a manifest relative path safely within ``dest_root``."""
    root = dest_root.resolve()
    target = (root / rel_path).resolve()
    try:
        target.relative_to(root / "data" / "external")
    except ValueError as exc:
        raise ValueError(f"Target escapes data/external/: {rel_path!r}") from exc
    return target


def sha256_file(path: Path) -> Tuple[str, int]:
    """Returns ``(hex_sha256, byte_count)`` for ``path``."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def verify_entry(entry: Dict[str, Any], dest_root: Path = BASE_DIR) -> Tuple[bool, str]:
    """Checks one manifest entry strictly against exact raw bytes and SHA-256."""
    validate_manifest_entry(entry)
    rel = entry["path"]
    target = resolve_target_path(dest_root, rel)
    if not target.is_file():
        return False, "missing"
    digest, size = sha256_file(target)
    if size == entry["bytes"] and digest == entry["sha256"]:
        return True, "ok"

    # Provide a clear diagnostic for legacy Windows CRLF checkouts without weakening verification.
    raw = target.read_bytes()
    if b"\r\n" in raw:
        lf_bytes = raw.replace(b"\r\n", b"\n")
        if len(lf_bytes) == entry["bytes"] and hashlib.sha256(lf_bytes).hexdigest() == entry["sha256"]:
            return False, (
                "crlf_mismatch (matches manifest after CRLF->LF; re-download raw LF bytes with --force)"
            )
    return False, f"checksum_mismatch (got bytes={size} sha256={digest}, expected bytes={entry['bytes']} sha256={entry['sha256']})"


def _fetch_bytes(url: str, max_bytes: Optional[int], timeout: int) -> bytes:
    """Downloads raw bytes from an allowlisted HTTPS URL."""
    headers = {"User-Agent": USER_AGENT}
    if max_bytes is not None:
        headers["Range"] = f"bytes=0-{max_bytes - 1}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if max_bytes is None:
            return resp.read()
        chunks: List[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = resp.read(min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


def download_entry(
    entry: Dict[str, Any],
    dest_root: Path = BASE_DIR,
    timeout: int = 30,
) -> Path:
    """Downloads one entry to a temp file, verifies SHA-256, and moves atomically."""
    validate_manifest_entry(entry)
    target = resolve_target_path(dest_root, entry["path"])
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.part")

    try:
        payload = _fetch_bytes(entry["url"], entry.get("max_bytes"), timeout=timeout)
        digest = hashlib.sha256(payload).hexdigest()
        size = len(payload)
        if size != entry["bytes"] or digest != entry["sha256"]:
            raise ValueError(
                f"Downloaded checksum mismatch for {entry['path']}: "
                f"got bytes={size} sha256={digest}, expected bytes={entry['bytes']} sha256={entry['sha256']}"
            )
        tmp_path.write_bytes(payload)
        tmp_path.replace(target)
        return target
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def filter_entries(entries: Iterable[Dict[str, Any]], source: Optional[str]) -> List[Dict[str, Any]]:
    items = list(entries)
    if not source:
        return items
    return [e for e in items if e.get("source") == source]


def sync_external_data(
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    dest_root: Path = BASE_DIR,
    verify_only: bool = False,
    force: bool = False,
    source: Optional[str] = None,
    timeout: int = 30,
) -> int:
    """Verifies and optionally downloads entries listed in the manifest."""
    manifest = load_manifest(manifest_path)
    entries = filter_entries(manifest["files"], source)
    if not entries:
        print(f"No manifest entries matched source={source!r}.", file=sys.stderr)
        return 1

    failures = 0
    downloaded = 0
    verified = 0

    for entry in entries:
        rel = entry["path"]
        ok, status = verify_entry(entry, dest_root=dest_root)
        if ok and not force:
            verified += 1
            print(f"[OK] {rel}")
            continue

        if verify_only:
            failures += 1
            print(f"[FAIL] {rel}: {status}", file=sys.stderr)
            continue

        try:
            print(f"[DOWNLOAD] {rel} <- {entry['url']}")
            download_entry(entry, dest_root=dest_root, timeout=timeout)
            downloaded += 1
            verified += 1
            print(f"[VERIFIED] {rel}")
        except Exception as exc:
            failures += 1
            print(f"[ERROR] {rel}: {exc}", file=sys.stderr)

    print(f"Summary: verified={verified}/{len(entries)}, downloaded={downloaded}, failed={failures}")
    return 0 if failures == 0 else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download and SHA-256 verify SentinelTrace external datasets."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Path to external_manifest.json.",
    )
    parser.add_argument(
        "--dest",
        type=Path,
        default=BASE_DIR,
        help="Repository root where data/external/ resides.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify existing files against the manifest without downloading.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download all selected entries even if already valid.",
    )
    parser.add_argument(
        "--source",
        type=str,
        default=None,
        help="Optional source filter (e.g. balabit_mouse_dynamics, huggingface_keystroke_processed, huggingface_lumos_web_agent).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP timeout in seconds per file.",
    )
    args = parser.parse_args(argv)
    if args.verify and args.force:
        print("Cannot combine --verify and --force.", file=sys.stderr)
        return 2
    return sync_external_data(
        manifest_path=args.manifest,
        dest_root=args.dest,
        verify_only=args.verify,
        force=args.force,
        source=args.source,
        timeout=args.timeout,
    )


if __name__ == "__main__":
    raise SystemExit(main())
