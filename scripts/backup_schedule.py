"""Scheduled backup runner: backup -> verify -> prune, with a lock.

Designed to be invoked by an external scheduler (Railway cron service,
systemd timer, or cron) -- it does not daemonise or schedule itself.
See docs/DEPLOYMENT.md "Backup schedule" for wiring examples.

Safety properties:
  - Refuses to run without BACKUP_DIR set (never guesses a location).
  - Takes an exclusive non-blocking lock file in BACKUP_DIR so two
    overlapping scheduler invocations cannot interleave backup/prune.
  - Backup filename is UTC-timestamped and never overwritten
    (db_ops refuses existing pairs without --force; we never pass it).
  - The new backup is verified before pruning; if backup or verify
    fails, nothing is pruned and the exit code is non-zero so the
    scheduler/alerting sees the failure.
  - Prune only removes fully validated pairs beyond BACKUP_KEEP
    newest (db_ops guarantee); --dry-run lists without deleting.
  - No secrets are printed; DATABASE_URL is read from the environment
    by db_ops and redacted from its errors.

Environment:
  DATABASE_URL   required (read by scripts/db_ops.py)
  BACKUP_DIR     required, directory for backup+manifest pairs
  BACKUP_KEEP    optional, newest backups to retain (default 14, >=1)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from scripts.db_ops import backup_database, prune_backups, verify_backup  # noqa: E402


def _acquire_lock(lock_fh) -> None:
    """Exclusive non-blocking lock: fcntl on POSIX, msvcrt on Windows."""
    try:
        import fcntl
    except ImportError:  # Windows
        import msvcrt
        lock_fh.seek(0)
        try:
            msvcrt.locking(lock_fh.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise BlockingIOError(str(exc)) from exc
    else:
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)


def run_backup_schedule(backup_dir: Path, keep: int, *, dry_run: bool = False,
                        now: datetime | None = None) -> dict:
    if keep < 1:
        raise ValueError("BACKUP_KEEP must be >= 1")
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%S%fZ")
    output = backup_dir / f"sentinel-{stamp}.db"
    lock_path = backup_dir / ".backup_schedule.lock"
    if lock_path.is_symlink():
        raise RuntimeError("backup lock path is a symlink; refusing")
    _lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(_lock_fd, "r+") as lock_fh:
        try:
            _acquire_lock(lock_fh)
        except BlockingIOError:
            raise RuntimeError(
                "another backup_schedule run holds the lock; skipping") from None
        created = backup_database(os.getenv("DATABASE_URL", ""), output)
        verified = verify_backup(output)
        removed = prune_backups(backup_dir, keep, dry_run=dry_run)
    return {"backup": str(output), "created": created,
            "verified": verified, "pruned": removed, "dry_run": dry_run}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create, verify and prune SentinelTrace DB backups "
                    "(run from an external scheduler).")
    parser.add_argument("--dry-run", action="store_true",
                        help="still create+verify the backup, but only "
                             "list what prune would remove")
    args = parser.parse_args(argv)
    backup_dir = os.getenv("BACKUP_DIR", "").strip()
    if not backup_dir:
        print(json.dumps({"error": "BACKUP_DIR is not set; refusing to "
                                   "guess a backup location"}),
              file=sys.stderr)
        return 2
    try:
        keep = int(os.getenv("BACKUP_KEEP", "14"))
    except ValueError:
        print(json.dumps({"error": "BACKUP_KEEP must be an integer"}),
              file=sys.stderr)
        return 2
    try:
        result = run_backup_schedule(Path(backup_dir), keep,
                                     dry_run=args.dry_run)
    except Exception as exc:  # db_ops already redacts its own errors
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
