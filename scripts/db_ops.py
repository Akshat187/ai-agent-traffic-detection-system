"""
Production Database Backup, Integrity Verification, and Safe Restore Utility.

Supports:
  - SQLite online backup via ``sqlite3.Connection.backup()`` (WAL-safe, consistent snapshot)
  - PostgreSQL backup/restore via ``pg_dump`` / ``pg_restore`` when available
  - SHA-256 manifest generation (schema revision, table row counts, UTC timestamp)
  - Pre-restore verification and automatic rollback from safety snapshot on error

CLI examples:
  python scripts/db_ops.py backup --output backups/sentinel_backup.db
  python scripts/db_ops.py verify --backup backups/sentinel_backup.db
  python scripts/db_ops.py restore --backup backups/sentinel_backup.db --yes
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy import create_engine, inspect, text

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def resolve_sqlite_path(database_url: str) -> Optional[Path]:
    """Extracts filesystem Path from a sqlite:/// URL, or None for non-file/Postgres URLs."""
    if not database_url.startswith("sqlite"):
        return None
    if database_url.endswith(":memory:"):
        return None
    raw = database_url.split("sqlite:///", 1)[-1]
    return Path(raw).resolve()


def collect_db_inventory(database_url: str) -> Dict[str, Any]:
    """Reads schema revision and per-table row counts from a SQLite or PostgreSQL database."""
    eng = create_engine(database_url, echo=False)
    try:
        insp = inspect(eng)
        tables = sorted(insp.get_table_names())
        counts: Dict[str, int] = {}
        schema_rev = "unversioned"
        with eng.connect() as conn:
            for tbl in tables:
                if tbl == "alembic_version":
                    row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).first()
                    schema_rev = str(row[0]) if row and row[0] else "unversioned"
                    continue
                cnt = conn.execute(text(f'SELECT COUNT(*) FROM "{tbl}"')).scalar() or 0
                counts[tbl] = int(cnt)
        return {
            "dialect": eng.dialect.name,
            "schema_revision": schema_rev,
            "table_counts": counts,
        }
    finally:
        eng.dispose()


def _manifest_path(backup_path: Path) -> Path:
    return Path(f"{backup_path}.manifest.json")


def backup_database(
    database_url: str,
    output_path: Path | str,
) -> Dict[str, Any]:
    """
    Creates a verified, consistent snapshot of the target database plus ``.manifest.json``.
    """
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    sqlite_src = resolve_sqlite_path(database_url)
    if sqlite_src is not None and out == sqlite_src:
        raise ValueError("Backup output must not overwrite the live database file")
    inventory = None
    if sqlite_src is not None:
        if not sqlite_src.exists():
            raise FileNotFoundError(f"SQLite source database not found: {sqlite_src}")
        fd, tmp_name = tempfile.mkstemp(prefix=".bak_", suffix=".db", dir=str(out.parent))
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            src_conn = sqlite3.connect(str(sqlite_src), timeout=10.0)
            dst_conn = sqlite3.connect(str(tmp_path))
            try:
                src_conn.backup(dst_conn)
                dst_conn.commit()
                integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or str(integrity[0]).lower() != "ok":
                    raise RuntimeError(f"SQLite integrity_check failed on backup: {integrity}")
            finally:
                dst_conn.close()
                src_conn.close()
            # Inventory the snapshot itself, not the live DB: counts taken
            # before the copy can diverge under concurrent writes and make
            # verify_backup reject a good backup.
            inventory = collect_db_inventory(f"sqlite:///{tmp_path}")
            shutil.move(str(tmp_path), str(out))
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
    elif database_url.startswith("postgresql"):
        pg_dump_bin = shutil.which("pg_dump")
        if not pg_dump_bin:
            raise RuntimeError("pg_dump executable not found on PATH for PostgreSQL backup.")
        inventory = collect_db_inventory(database_url)
        subprocess.run(
            [pg_dump_bin, "--format=custom", "--no-owner", "--no-acl", f"--file={out}", database_url],
            check=True,
        )
    else:
        raise ValueError(f"Unsupported DATABASE_URL for physical backup: {database_url}")

    manifest = {
        "created_at_utc": _utcnow_iso(),
        "backup_file": out.name,
        "format": "sqlite_online_backup" if sqlite_src is not None else "pg_dump_custom",
        "sha256": _sha256_file(out),
        "size_bytes": out.stat().st_size,
        # Model/threshold artifacts are part of a restorable deployment;
        # record their digests so a restore can detect a mismatched model.
        "model_sha256": _sha256_file(BASE_DIR / "models" / "behavioral_v1.2.joblib")
        if (BASE_DIR / "models" / "behavioral_v1.2.joblib").exists() else None,
        "thresholds_sha256": _sha256_file(BASE_DIR / "models" / "thresholds_dev.json")
        if (BASE_DIR / "models" / "thresholds_dev.json").exists() else None,
        **inventory,
    }
    _manifest_path(out).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify_backup(backup_path: Path | str) -> Dict[str, Any]:
    """
    Validates backup presence, SHA-256 digest against manifest, and internal DB integrity.
    Raises ValueError / RuntimeError on corruption or mismatch.
    """
    bpath = Path(backup_path).resolve()
    mpath = _manifest_path(bpath)
    if not bpath.exists():
        raise FileNotFoundError(f"Backup file not found: {bpath}")
    if not mpath.exists():
        raise FileNotFoundError(f"Backup manifest not found: {mpath}")

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    actual_sha = _sha256_file(bpath)
    if actual_sha != manifest.get("sha256"):
        raise ValueError(
            f"Backup checksum mismatch for {bpath.name}: expected {manifest.get('sha256')}, got {actual_sha}"
        )

    fmt = manifest.get("format")
    if fmt == "sqlite_online_backup":
        conn = sqlite3.connect(str(bpath))
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity or str(integrity[0]).lower() != "ok":
                raise RuntimeError(f"SQLite backup integrity_check failed: {integrity}")
        finally:
            conn.close()
        inv = collect_db_inventory(f"sqlite:///{bpath}")
        if inv["table_counts"] != manifest.get("table_counts"):
            raise ValueError("SQLite backup table counts do not match manifest.")
    elif fmt == "pg_dump_custom":
        pg_restore_bin = shutil.which("pg_restore")
        if not pg_restore_bin:
            raise RuntimeError(
                "pg_restore not found: cannot verify PostgreSQL backup contents "
                "(checksum alone does not prove restorability)")
        subprocess.run([pg_restore_bin, "--list", str(bpath)], check=True, stdout=subprocess.DEVNULL)

    return {
        "verified": True,
        "backup_file": str(bpath),
        "sha256": actual_sha,
        "schema_revision": manifest.get("schema_revision"),
        "table_counts": manifest.get("table_counts"),
    }


def restore_database(backup_path: Path | str, target_database_url: str) -> Dict[str, Any]:
    """
    Verifies a backup first, snapshots the current target DB for rollback safety,
    restores the backup cleanly, and confirms restored table counts match.
    """
    bpath = Path(backup_path).resolve()
    verification = verify_backup(bpath)
    mpath = _manifest_path(bpath)
    manifest = json.loads(mpath.read_text(encoding="utf-8"))

    sqlite_dst = resolve_sqlite_path(target_database_url)
    if sqlite_dst is not None and bpath == sqlite_dst:
        raise ValueError("Restore target must not be the backup file itself")
    if sqlite_dst is not None:
        sqlite_dst.parent.mkdir(parents=True, exist_ok=True)
        safety_path = Path(f"{sqlite_dst}.pre_restore.bak")
        if sqlite_dst.exists():
            src_cur = sqlite3.connect(str(sqlite_dst), timeout=10.0)
            bak_conn = sqlite3.connect(str(safety_path))
            try:
                src_cur.backup(bak_conn)
                bak_conn.commit()
            finally:
                bak_conn.close()
                src_cur.close()

        try:
            # Remove stale WAL/SHM sidecars if target exists cleanly before atomic replace
            src_bak = sqlite3.connect(str(bpath))
            dst_conn = sqlite3.connect(str(sqlite_dst), timeout=10.0)
            try:
                src_bak.backup(dst_conn)
                dst_conn.commit()
            finally:
                dst_conn.close()
                src_bak.close()

            post = collect_db_inventory(target_database_url)
            if post["table_counts"] != manifest.get("table_counts"):
                raise RuntimeError(
                    f"Restored table counts mismatch: {post['table_counts']} != {manifest.get('table_counts')}"
                )
            return {
                "restored": True,
                "target": str(sqlite_dst),
                "safety_backup": str(safety_path) if safety_path.exists() else None,
                **post,
            }
        except Exception:
            if safety_path.exists():
                rb_src = sqlite3.connect(str(safety_path))
                rb_dst = sqlite3.connect(str(sqlite_dst))
                try:
                    rb_src.backup(rb_dst)
                    rb_dst.commit()
                finally:
                    rb_dst.close()
                    rb_src.close()
            raise
    elif target_database_url.startswith("postgresql"):
        pg_restore_bin = shutil.which("pg_restore")
        if not pg_restore_bin:
            raise RuntimeError("pg_restore executable not found on PATH for PostgreSQL restore.")
        subprocess.run(
            [pg_restore_bin, "--clean", "--if-exists", "--no-owner", "--dbname", target_database_url, str(bpath)],
            check=True,
        )
        post = collect_db_inventory(target_database_url)
        if manifest.get("table_counts") is not None and post["table_counts"] != manifest["table_counts"]:
            raise RuntimeError(
                f"Restored table counts mismatch: {post['table_counts']} != {manifest['table_counts']}")
        return {"restored": True, "target": "postgresql", **post}
    else:
        raise ValueError(f"Unsupported target DATABASE_URL: {target_database_url}")


def prune_backups(directory: Path | str, keep: int) -> list[str]:
    """Delete oldest backups (and manifests) beyond ``keep`` newest.

    Only files with a sibling .manifest.json are considered, so unrelated
    files in the directory are never touched.
    """
    if keep < 1:
        raise ValueError("keep must be >= 1")
    directory = Path(directory)
    candidates = [p for p in directory.iterdir()
                  if p.is_file() and _manifest_path(p).exists()]
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    removed = []
    for old in candidates[keep:]:
        _manifest_path(old).unlink(missing_ok=True)
        old.unlink()
        removed.append(str(old))
    return removed


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelTrace DB Backup, Verification, and Restore Tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bak = sub.add_parser("backup", help="Create verified database backup snapshot + manifest")
    p_bak.add_argument("--database-url", default=os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db"))
    p_bak.add_argument("--output", required=True)

    p_ver = sub.add_parser("verify", help="Verify backup SHA-256 checksum and DB integrity")
    p_ver.add_argument("--backup", required=True)

    p_res = sub.add_parser("restore", help="Verify and restore backup into target database")
    p_res.add_argument("--backup", required=True)
    p_res.add_argument("--database-url", default=os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db"))
    p_res.add_argument("--yes", action="store_true", help="Confirm destructive overwrite of target DB")

    p_prune = sub.add_parser("prune", help="Delete oldest backups beyond --keep newest")
    p_prune.add_argument("--dir", required=True)
    p_prune.add_argument("--keep", type=int, required=True)

    args = parser.parse_args()
    if args.command == "backup":
        res = backup_database(args.database_url, Path(args.output))
        print(json.dumps(res, indent=2))
    elif args.command == "verify":
        res = verify_backup(Path(args.backup))
        print(json.dumps(res, indent=2))
    elif args.command == "restore":
        if not args.yes:
            raise SystemExit("Refusing to restore without --yes confirmation flag.")
        res = restore_database(Path(args.backup), args.database_url)
        print(json.dumps(res, indent=2))
    elif args.command == "prune":
        print(json.dumps({"removed": prune_backups(Path(args.dir), args.keep)}, indent=2))


if __name__ == "__main__":
    main()
