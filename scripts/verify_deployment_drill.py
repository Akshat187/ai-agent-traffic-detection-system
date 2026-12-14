"""Live deployment drill: Alembic cycle + PG backup/restore + Redis ping.

Run against throwaway staging databases only. Refuses database names that
do not contain 'test' or 'drill' so it cannot wipe a production database
via the downgrade-to-base step.

Env:
  DRILL_DATABASE_URL   PostgreSQL URL (db name must contain test/drill)
  DRILL_RESTORE_URL    second PostgreSQL URL for restore target
  REDIS_URL            optional; pinged when set
Exit 0 only if every step passes. No secret values are printed.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))


def _guard(url: str, label: str) -> None:
    name = (urlsplit(url).path or "").lstrip("/").lower()
    if not name or not any(k in name for k in ("test", "drill")):
        raise SystemExit(
            f"Refusing: {label} database name must contain 'test' or "
            f"'drill' (got a name that does not); drill runs downgrade base")


def _alembic(url: str, *args: str) -> None:
    env = {**os.environ, "DATABASE_URL": url}
    result = subprocess.run([sys.executable, "-m", "alembic", *args],
                            cwd=BASE_DIR, env=env, capture_output=True,
                            text=True)
    if result.returncode != 0:
        print(result.stdout[-2000:], file=sys.stderr)
        print(result.stderr[-2000:], file=sys.stderr)
        raise SystemExit(f"alembic {' '.join(args)} failed")


def main() -> int:
    src = os.getenv("DRILL_DATABASE_URL", "")
    dst = os.getenv("DRILL_RESTORE_URL", "")
    if not src or not dst:
        print("DRILL_DATABASE_URL and DRILL_RESTORE_URL are required",
              file=sys.stderr)
        return 2
    _guard(src, "DRILL_DATABASE_URL")
    _guard(dst, "DRILL_RESTORE_URL")
    if src == dst:
        print("Refusing: restore target equals source", file=sys.stderr)
        return 2

    print("alembic upgrade head"); _alembic(src, "upgrade", "head")
    print("alembic downgrade base"); _alembic(src, "downgrade", "base")
    print("alembic upgrade head (again)"); _alembic(src, "upgrade", "head")

    from sqlalchemy import create_engine, text
    engine = create_engine(src)
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE IF NOT EXISTS drill_probe (id int primary key)"))
        conn.execute(text(
            "INSERT INTO drill_probe VALUES (1) ON CONFLICT DO NOTHING"))
    engine.dispose()

    from scripts.db_ops import backup_database, restore_database, verify_backup
    with tempfile.TemporaryDirectory() as tmp:
        backup = Path(tmp) / "drill.pgdump"
        print("backup"); backup_database(src, backup)
        print("verify"); verify_backup(backup)
        _alembic(dst, "upgrade", "head")
        print("restore into drill target")
        restore_database(backup, dst)

    engine = create_engine(dst)
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT count(*) FROM drill_probe")).scalar()
    engine.dispose()
    if rows != 1:
        print(f"FAIL: restored drill_probe rows={rows}, expected 1",
              file=sys.stderr)
        return 1
    print("restore row-count check passed")

    redis_url = os.getenv("REDIS_URL", "")
    if redis_url:
        import redis
        client = redis.Redis.from_url(redis_url, socket_timeout=5)
        if not client.ping():
            print("FAIL: Redis ping", file=sys.stderr)
            return 1
        print("redis ping passed")
    print("DRILL PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
