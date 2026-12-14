"""
Production Database Backup, Integrity Verification, and Safe Restore Utility.

Supports:
  - SQLite online backup via ``sqlite3.Connection.backup()`` (WAL-safe,
    consistent snapshot, progress-deadline timeout so it cannot hang)
  - PostgreSQL backup/restore via ``pg_dump`` / ``pg_restore`` when available.
    Inventory and dump share one exported repeatable-read snapshot
    (``pg_export_snapshot`` + ``pg_dump --snapshot``), so manifest row counts
    describe the dump exactly even under concurrent writes. Credentials are
    passed to the PG tools via ``PG*`` environment variables, never argv,
    and are redacted from every error message.
  - SHA-256 manifest generation (schema revision, table row counts, UTC
    timestamp, model/threshold digests). The backup+manifest pair is written
    to temp files, fsynced, chmod 0600, then atomically renamed (manifest
    last, as the commit marker); a crash mid-pair leaves a checksum/name
    mismatch that verify rejects, never a silently mismatched pair.
    Existing backups are never overwritten without explicit ``force``.
  - Verification rejects unknown/missing formats, malformed manifest fields,
    empty (no-table) backups, schema revisions that differ from the manifest
    or from the current Alembic head, and model/threshold digest mismatches
    (deliberate old-schema/old-model restores use the allow_* flags).
    NOTE: the manifest is unauthenticated -- verify proves integrity against
    accidental corruption and inconsistent tampering, not against an attacker
    who can rewrite both backup and manifest consistently.
    NOTE: PostgreSQL verify inspects the dump table-of-contents
    (``pg_restore --list``) plus checksum/manifest; it does not validate data
    pages. Data is validated at restore time by post-restore row-count and
    schema checks, with rollback from a pre-restore safety snapshot on any
    mismatch or failure.
  - Restore refuses cross-format targets (SQLite backup into PostgreSQL and
    vice versa), same-file collisions (including hardlinks and the
    manifest/safety-snapshot paths), and snapshots the current target first
    so a failed restore rolls back instead of destroying the live DB.
  - Prune only deletes backups whose manifest fully validates (format,
    naming, checksum, counts, created_at), ordered by manifest
    ``created_at_utc`` (never mtime), after fully verifying the newest
    survivor; supports ``dry_run``. Symlinks, hardlinks, directories and
    unverified files are never touched. The backup file is deleted before
    its manifest, so a crash leaves at worst an orphan manifest (cleaned up
    by a later prune), never an unverifiable orphan backup.

CLI examples:
  python scripts/db_ops.py backup --output backups/sentinel_backup.db
  python scripts/db_ops.py verify --backup backups/sentinel_backup.db
  python scripts/db_ops.py restore --backup backups/sentinel_backup.db --yes
  python scripts/db_ops.py prune --dir backups --keep 14 --dry-run
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit

from sqlalchemy import create_engine, inspect, text

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

_SQLITE_BACKUP_TIMEOUT_SECONDS = 600.0
_PG_COMMAND_TIMEOUT_SECONDS = 3600.0
_KNOWN_FORMATS = {"sqlite_online_backup": "sqlite", "pg_dump_custom": "postgresql"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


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


# --------------------------------------------------------------------------
# URL handling / redaction
# --------------------------------------------------------------------------

def _url_scheme(database_url: str) -> str:
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://", database_url or "")
    return m.group(1).lower() if m else ""


def _url_kind(database_url: str) -> str:
    """'sqlite', 'postgresql', or '' for unsupported. Never echoes the URL."""
    scheme = _url_scheme(database_url)
    if scheme == "sqlite" or scheme.startswith("sqlite+"):
        return "sqlite"
    if scheme in ("postgresql", "postgres") or scheme.startswith("postgresql+"):
        return "postgresql"
    return ""


def resolve_sqlite_path(database_url: str) -> Optional[Path]:
    """Extracts filesystem Path from a sqlite:/// URL, or None for non-file URLs."""
    if _url_kind(database_url) != "sqlite":
        return None
    rest = database_url.split("://", 1)[-1]
    if rest in (":memory:", "/:memory:") or rest.startswith(":memory:?"):
        return None
    raw = rest.split("?", 1)[0]
    # sqlite:///relative/path -> rest="/relative/path"; sqlite:////abs -> "//abs"
    if raw.startswith("//"):
        path_str = raw[1:]
    elif raw.startswith("/"):
        path_str = raw[1:]
    else:
        path_str = raw
    if not path_str or path_str == ":memory:":
        return None
    return Path(unquote(path_str)).resolve()


def _redact(message: str, *secrets: Optional[str]) -> str:
    out = str(message)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    out = re.sub(r"(://[^/@\s:]+:)[^/@\s]+@", r"\1***@", out)
    out = re.sub(r"(PGPASSWORD=)\S+", r"\1***", out)
    out = re.sub(r"(password=)[^\s'\"]+", r"\1***", out, flags=re.IGNORECASE)
    return out


def _url_password(database_url: str) -> Optional[str]:
    try:
        return unquote(urlsplit(database_url).password or "") or None
    except Exception:
        return None


def _url_secrets(database_url: str) -> Tuple[Optional[str], ...]:
    """Raw + decoded password forms, for redaction of tool/SQLAlchemy errors."""
    try:
        raw = urlsplit(database_url).password
    except Exception:
        return ()
    if not raw:
        return ()
    return (raw, unquote(raw), database_url)


# --------------------------------------------------------------------------
# Same-file guards / atomic file helpers
# --------------------------------------------------------------------------

def _same_file(a: Path, b: Path) -> bool:
    """True if a and b are the same file (hardlink/symlink aware) or same path."""
    try:
        if os.path.samefile(a, b):
            return True
    except OSError:
        pass
    return Path(a).resolve() == Path(b).resolve()


def _guard_distinct(pairs: list[Tuple[str, Path, str, Path]]) -> None:
    for name_a, path_a, name_b, path_b in pairs:
        if _same_file(path_a, path_b):
            raise ValueError(
                f"Refusing: {name_a} ({path_a}) and {name_b} ({path_b}) "
                "are the same file")


def _sidecar_paths(db_path: Path) -> list[Path]:
    return [Path(f"{db_path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]


def _fsync_file(path: Path) -> None:
    fd = os.open(path, os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_replace(tmp_path: Path, dest: Path) -> None:
    os.replace(tmp_path, dest)
    _fsync_dir(dest.parent)


def _write_manifest_temp(manifest: Dict[str, Any], directory: Path) -> Path:
    fd, tmp_name = tempfile.mkstemp(prefix=".manifest_", suffix=".json", dir=str(directory))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(manifest, indent=2))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


def _commit_backup_pair(tmp_backup: Path, manifest: Dict[str, Any],
                        out: Path, manifest_path: Path) -> None:
    """Atomically install backup then manifest (manifest = commit marker)."""
    os.chmod(tmp_backup, 0o600)
    _fsync_file(tmp_backup)
    tmp_manifest = _write_manifest_temp(manifest, out.parent)
    try:
        _atomic_replace(tmp_backup, out)
        _atomic_replace(tmp_manifest, manifest_path)
    finally:
        tmp_manifest.unlink(missing_ok=True)


def _manifest_path(backup_path: Path) -> Path:
    return Path(f"{backup_path}.manifest.json")


# --------------------------------------------------------------------------
# Model / threshold artifacts + expected schema head
# --------------------------------------------------------------------------

def _artifact_paths() -> Dict[str, Path]:
    model = os.getenv("MODEL_PATH") or str(BASE_DIR / "models" / "behavioral_v1.2.joblib")
    thresholds = os.getenv("THRESHOLDS_PATH") or str(BASE_DIR / "models" / "thresholds_dev.json")
    paths = {}
    for key, raw in (("model", model), ("thresholds", thresholds)):
        p = Path(raw)
        paths[key] = p if p.is_absolute() else (BASE_DIR / p)
    return paths


def _expected_schema_revision() -> Optional[str]:
    """Current Alembic head parsed from alembic/versions, or None if unknown."""
    versions = BASE_DIR / "alembic" / "versions"
    revisions: set[str] = set()
    downs: set[str] = set()
    try:
        files = sorted(versions.glob("*.py"))
    except OSError:
        return None
    for f in files:
        try:
            src = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        m = re.search(r'^revision(?:\s*:\s*[^=]+)?\s*=\s*["\']([^"\']+)["\']', src, re.M)
        if m:
            revisions.add(m.group(1))
        m = re.search(r'^down_revision(?:\s*:\s*[^=]+)?\s*=\s*(.+)$', src, re.M)
        if m:
            downs.update(re.findall(r'["\']([^"\']+)["\']', m.group(1)))
    heads = revisions - downs
    return heads.pop() if len(heads) == 1 else None


# --------------------------------------------------------------------------
# Inventory
# --------------------------------------------------------------------------

def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sqlite_ro_connect(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)


def _sqlite_inventory(path: Path) -> Dict[str, Any]:
    """Schema revision + row counts from a SQLite file, opened read-only."""
    if not path.exists():
        raise FileNotFoundError(f"SQLite database not found: {path}")
    conn = _sqlite_ro_connect(path)
    try:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts: Dict[str, int] = {}
        schema_rev = "unversioned"
        for tbl in tables:
            if tbl == "alembic_version":
                rows = [str(r[0]) for r in conn.execute(
                    "SELECT version_num FROM alembic_version") if r[0]]
                schema_rev = rows[0] if len(rows) == 1 else (
                    ",".join(sorted(rows)) if rows else "unversioned")
                continue
            counts[tbl] = int(conn.execute(
                f"SELECT COUNT(*) FROM {_quote_ident(tbl)}").fetchone()[0])
        return {"dialect": "sqlite", "schema_revision": schema_rev,
                "table_counts": counts}
    finally:
        conn.close()


def _inventory_from_conn(conn: Any, dialect: str) -> Dict[str, Any]:
    insp = inspect(conn)
    tables = sorted(insp.get_table_names())
    counts: Dict[str, int] = {}
    schema_rev = "unversioned"
    for tbl in tables:
        if tbl == "alembic_version":
            rows = [str(r[0]) for r in conn.execute(
                text("SELECT version_num FROM alembic_version")) if r[0]]
            schema_rev = rows[0] if len(rows) == 1 else (
                ",".join(sorted(rows)) if rows else "unversioned")
            continue
        cnt = conn.execute(text(f"SELECT COUNT(*) FROM {_quote_ident(tbl)}")).scalar() or 0
        counts[tbl] = int(cnt)
    return {"dialect": dialect, "schema_revision": schema_rev, "table_counts": counts}


def collect_db_inventory(database_url: str) -> Dict[str, Any]:
    """Reads schema revision and per-table row counts from a SQLite or PostgreSQL database."""
    kind = _url_kind(database_url)
    if kind == "sqlite":
        path = resolve_sqlite_path(database_url)
        if path is None:
            raise ValueError("Cannot inventory an in-memory SQLite database")
        return _sqlite_inventory(path)
    if kind != "postgresql":
        raise ValueError(
            f"Unsupported DATABASE_URL scheme '{_url_scheme(database_url)}' for inventory")
    eng = create_engine(database_url.replace("postgres://", "postgresql+psycopg://", 1) if database_url.startswith("postgres://") else database_url, echo=False, isolation_level="REPEATABLE READ")
    try:
        with eng.connect() as conn:
            with conn.begin():
                return _inventory_from_conn(conn, eng.dialect.name)
    except Exception as exc:
        raise RuntimeError(_redact(
            f"PostgreSQL inventory failed: {exc}", *_url_secrets(database_url))) from None
    finally:
        eng.dispose()


@contextmanager
def _pg_snapshot_inventory(database_url: str) -> Iterator[Tuple[Dict[str, Any], str]]:
    """Yield (inventory, snapshot_id) from one repeatable-read transaction.

    The transaction is held open while the caller runs
    ``pg_dump --snapshot=<snapshot_id>``, so the dump and the inventory
    describe exactly the same database state.
    """
    eng = create_engine(database_url.replace("postgres://", "postgresql+psycopg://", 1) if database_url.startswith("postgres://") else database_url, echo=False, isolation_level="REPEATABLE READ")
    try:
        with eng.connect() as conn:
            with conn.begin():
                snapshot = conn.execute(text("SELECT pg_export_snapshot()")).scalar()
                inventory = _inventory_from_conn(conn, eng.dialect.name)
                yield inventory, str(snapshot)
    except Exception as exc:
        raise RuntimeError(_redact(
            f"PostgreSQL snapshot inventory failed: {exc}",
            *_url_secrets(database_url))) from None
    finally:
        eng.dispose()


# --------------------------------------------------------------------------
# PostgreSQL subprocess plumbing (credentials via PG* env, never argv)
# --------------------------------------------------------------------------

_PG_QUERY_ENV = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "application_name": "PGAPPNAME",
    "options": "PGOPTIONS",
    "host": "PGHOST",
    "port": "PGPORT",
    "user": "PGUSER",
    "password": "PGPASSWORD",
    "dbname": "PGDATABASE",
}


def _pg_env(database_url: str) -> Tuple[Dict[str, str], str]:
    """Build libpq environment from a postgresql:// URL. Returns (env, dbname)."""
    parts = urlsplit(database_url)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") and k != "DATABASE_URL"}
    if parts.hostname:
        env["PGHOST"] = unquote(parts.hostname)
    if parts.port:
        env["PGPORT"] = str(parts.port)
    if parts.username:
        env["PGUSER"] = unquote(parts.username)
    if parts.password:
        env["PGPASSWORD"] = unquote(parts.password)
    dbname = unquote(parts.path.lstrip("/"))
    if dbname:
        env["PGDATABASE"] = dbname
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        env_key = _PG_QUERY_ENV.get(key)
        if env_key is None:
            raise ValueError(
                f"Unsupported PostgreSQL URL parameter '{key}' "
                "(refusing to silently drop it)")
        env[env_key] = value
        if env_key == "PGDATABASE":
            dbname = value
    if not dbname:
        raise ValueError("PostgreSQL DATABASE_URL has no database name")
    return env, dbname


def _run_pg(argv: list[str], env: Optional[Dict[str, str]] = None,
            capture_stdout: bool = False,
            secrets: Tuple[Optional[str], ...] = ()) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            argv, env=env, timeout=_PG_COMMAND_TIMEOUT_SECONDS,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"{Path(argv[0]).name} timed out after "
            f"{_PG_COMMAND_TIMEOUT_SECONDS:.0f}s") from None
    except OSError as exc:
        raise RuntimeError(_redact(f"Could not run {Path(argv[0]).name}: {exc}",
                                   *secrets)) from None
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()[-5:]
        raise RuntimeError(_redact(
            f"{Path(argv[0]).name} failed (exit {proc.returncode}): "
            + " | ".join(tail), *secrets))
    return proc


def _pg_dump_to(database_url: str, tmp_out: Path, snapshot: str) -> None:
    pg_dump_bin = _which_or_raise("pg_dump", "PostgreSQL backup")
    env, _dbname = _pg_env(database_url)
    _run_pg([pg_dump_bin, "--format=custom", "--no-owner", "--no-acl",
             f"--snapshot={snapshot}", f"--file={tmp_out}"],
            env=env, secrets=_url_secrets(database_url))


def _which_or_raise(binary: str, purpose: str) -> str:
    import shutil
    found = shutil.which(binary)
    if not found:
        raise RuntimeError(f"{binary} executable not found on PATH for {purpose}.")
    return found


# pg_dump/pg_restore >= 17 emit ``SET transaction_timeout = 0;`` (a PG17+
# GUC) even when dumping a PG16-or-older server, so a strict restore into
# such a server dies on that first statement. The native restore runs with
# --single-transaction --exit-on-error, so that failure is atomic (nothing
# applied) and a filtered retry is safe: stream the archive back out as SQL,
# drop only the first exact occurrence of that line (table data containing
# the same text later is untouched), and feed psql in one transaction.
_TXN_TIMEOUT_SET_LINE = b"SET transaction_timeout = 0;"


def _is_txn_timeout_mismatch(exc: BaseException) -> bool:
    msg = str(exc)
    return ("transaction_timeout" in msg
            and "unrecognized configuration parameter" in msg)


def _pg_restore_filtered(pg_restore_bin: str, dump: Path, env: Dict[str, str],
                         dbname: str,
                         secrets: Tuple[Optional[str], ...]) -> None:
    import threading

    psql_bin = _which_or_raise(
        "psql", "PostgreSQL restore (client/server version mismatch fallback)")
    restore_argv = [pg_restore_bin, "--clean", "--if-exists", "--no-owner",
                    "--file=-", str(dump)]
    psql_argv = [psql_bin, "--no-psqlrc", "--single-transaction",
                 "--set=ON_ERROR_STOP=1", "--quiet", f"--dbname={dbname}"]
    try:
        restore_proc = subprocess.Popen(
            restore_argv, env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        try:
            psql_proc = subprocess.Popen(
                psql_argv, env=env, stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except OSError:
            restore_proc.kill()
            restore_proc.wait()
            raise
    except OSError as exc:
        raise RuntimeError(_redact(
            f"Could not run filtered pg_restore/psql restore: {exc}",
            *secrets)) from None

    stderr_chunks: Dict[str, list] = {"pg_restore": [], "psql": []}

    def _drain(name: str, stream: Any) -> None:
        try:
            for chunk in iter(lambda: stream.read(65536), b""):
                chunks = stderr_chunks[name]
                chunks.append(chunk)
                # Keep only a bounded tail for the error message.
                while sum(len(c) for c in chunks) > 65536 and len(chunks) > 1:
                    chunks.pop(0)
        except (OSError, ValueError):
            pass

    def _pump() -> None:
        dropped = False
        try:
            assert restore_proc.stdout is not None
            assert psql_proc.stdin is not None
            for line in restore_proc.stdout:
                if not dropped and line.rstrip(b"\r\n") == _TXN_TIMEOUT_SET_LINE:
                    dropped = True
                    continue
                psql_proc.stdin.write(line)
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                if psql_proc.stdin is not None:
                    psql_proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass

    threads = [
        threading.Thread(target=_drain, args=("pg_restore", restore_proc.stderr),
                         daemon=True),
        threading.Thread(target=_drain, args=("psql", psql_proc.stderr),
                         daemon=True),
        threading.Thread(target=_pump, daemon=True),
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + _PG_COMMAND_TIMEOUT_SECONDS
    try:
        restore_rc = restore_proc.wait(
            timeout=max(0.0, deadline - time.monotonic()))
        psql_rc = psql_proc.wait(
            timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        restore_proc.kill()
        psql_proc.kill()
        restore_proc.wait()
        psql_proc.wait()
        raise RuntimeError(
            f"filtered pg_restore/psql restore timed out after "
            f"{_PG_COMMAND_TIMEOUT_SECONDS:.0f}s") from None
    for thread in threads:
        thread.join(timeout=10)
    if restore_rc != 0 or psql_rc != 0:
        details = []
        for name, rc in (("pg_restore", restore_rc), ("psql", psql_rc)):
            if rc != 0:
                tail = b"".join(stderr_chunks[name]).decode(
                    "utf-8", "replace").strip().splitlines()[-5:]
                details.append(f"{name} failed (exit {rc}): "
                               + " | ".join(tail))
        raise RuntimeError(_redact("; ".join(details), *secrets))


# --------------------------------------------------------------------------
# SQLite copy with deadline
# --------------------------------------------------------------------------

def _sqlite_copy(src: Path, tmp_dst: Path, *, src_readonly: bool) -> None:
    """Copy src into pre-created tmp_dst via the online backup API.

    A progress callback enforces a deadline (the backup-into-itself hang and
    other stalls become a TimeoutError), integrity is checked, and the
    destination is switched out of WAL mode so the file is standalone.
    """
    deadline = time.monotonic() + _SQLITE_BACKUP_TIMEOUT_SECONDS

    def _progress(_status: int, _remaining: int, _total: int) -> None:
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"SQLite backup copy exceeded {_SQLITE_BACKUP_TIMEOUT_SECONDS:.0f}s")

    src_conn = (_sqlite_ro_connect(src) if src_readonly
                else sqlite3.connect(str(src), timeout=10.0))
    dst_conn = sqlite3.connect(str(tmp_dst), timeout=10.0)
    try:
        src_conn.backup(dst_conn, pages=256, progress=_progress)
        dst_conn.commit()
        dst_conn.execute("PRAGMA journal_mode=DELETE")
        integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()
        if not integrity or str(integrity[0]).lower() != "ok":
            raise RuntimeError(f"SQLite integrity_check failed on copy: {integrity}")
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()
    if time.monotonic() > deadline:
        raise TimeoutError(
            f"SQLite backup copy exceeded {_SQLITE_BACKUP_TIMEOUT_SECONDS:.0f}s")
    os.chmod(tmp_dst, 0o600)
    _fsync_file(tmp_dst)


def _make_temp(directory: Path, prefix: str, suffix: str) -> Path:
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(directory))
    os.close(fd)
    return Path(tmp_name)


# --------------------------------------------------------------------------
# Manifest validation
# --------------------------------------------------------------------------

def _load_manifest(mpath: Path) -> Dict[str, Any]:
    try:
        raw = mpath.read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(f"Backup manifest not readable: {mpath}") from exc
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError(f"Backup manifest is not valid JSON: {mpath.name}") from None
    if not isinstance(manifest, dict):
        raise ValueError("Backup manifest must be a JSON object")
    return manifest


def _validate_manifest_fields(manifest: Dict[str, Any], bpath: Path) -> None:
    """Strict field/type validation. Raises ValueError on any problem."""
    fmt = manifest.get("format")
    if fmt not in _KNOWN_FORMATS:
        raise ValueError(f"Unknown or missing backup format in manifest: {fmt!r}")
    if manifest.get("dialect") != _KNOWN_FORMATS[fmt]:
        raise ValueError(
            f"Manifest dialect {manifest.get('dialect')!r} does not match format {fmt!r}")
    if manifest.get("backup_file") != bpath.name:
        raise ValueError(
            f"Manifest backup_file {manifest.get('backup_file')!r} does not match "
            f"backup file name {bpath.name!r}")
    created = manifest.get("created_at_utc")
    if not isinstance(created, str):
        raise ValueError("Manifest created_at_utc must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Manifest created_at_utc is not a valid ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        raise ValueError("Manifest created_at_utc must include a timezone")
    size = manifest.get("size_bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise ValueError("Manifest size_bytes must be a positive integer")
    if size != bpath.stat().st_size:
        raise ValueError(
            f"Backup size mismatch for {bpath.name}: manifest {size}, "
            f"actual {bpath.stat().st_size}")
    schema = manifest.get("schema_revision")
    if not isinstance(schema, str) or not schema:
        raise ValueError("Manifest schema_revision must be a non-empty string")
    counts = manifest.get("table_counts")
    if not isinstance(counts, dict) or not counts:
        raise ValueError("Manifest table_counts must be a non-empty object "
                         "(empty database backups are not restorable)")
    for tbl, cnt in counts.items():
        if not isinstance(tbl, str) or not tbl:
            raise ValueError("Manifest table_counts keys must be non-empty strings")
        if isinstance(cnt, bool) or not isinstance(cnt, int) or cnt < 0:
            raise ValueError(
                f"Manifest table_counts[{tbl!r}] must be a non-negative integer")
    for key in ("model_sha256", "thresholds_sha256"):
        value = manifest.get(key)
        if value is not None and not (isinstance(value, str) and _HEX64.match(value)):
            raise ValueError(f"Manifest {key} must be null or a SHA-256 hex digest")


def _check_schema_and_artifacts(manifest: Dict[str, Any], *,
                                allow_schema_mismatch: bool,
                                allow_model_mismatch: bool) -> list[str]:
    warnings: list[str] = []
    schema = manifest["schema_revision"]
    expected = _expected_schema_revision()
    if schema == "unversioned":
        warnings.append("schema_revision is unversioned; cannot compare to Alembic head")
    elif expected is not None and schema != expected:
        if not allow_schema_mismatch:
            raise ValueError(
                f"Backup schema revision {schema!r} does not match current "
                f"expected Alembic head {expected!r} "
                "(use allow_schema_mismatch for a deliberate old-schema restore)")
        warnings.append(f"schema revision {schema} != current head {expected} (allowed)")
    for key, label in (("model_sha256", "model"), ("thresholds_sha256", "thresholds")):
        recorded = manifest.get(key)
        path = _artifact_paths()[label]
        if recorded is None:
            if path.exists():
                warnings.append(f"{label} digest not recorded in manifest; not compared")
            continue
        if not path.exists():
            warnings.append(f"{label} file not present; recorded digest not compared")
            continue
        actual = _sha256_file(path)
        if not hmac.compare_digest(actual, recorded):
            if not allow_model_mismatch:
                raise ValueError(
                    f"{label} digest mismatch: backup was taken with a different "
                    f"{label} file than the one currently present "
                    "(use allow_model_mismatch for a deliberate mismatch)")
            warnings.append(f"{label} digest mismatch (allowed)")
    return warnings


# --------------------------------------------------------------------------
# Backup
# --------------------------------------------------------------------------

def backup_database(
    database_url: str,
    output_path: Path | str,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Creates a verified, consistent snapshot of the target database plus ``.manifest.json``.
    Refuses to overwrite an existing backup/manifest unless ``force`` is set,
    and refuses any same-file collision with the live database (hardlinks
    and the manifest path included).
    """
    raw_out = Path(output_path)
    if raw_out.is_symlink() or _manifest_path(raw_out).is_symlink():
        raise ValueError("Refusing to write a backup through a symlink")
    out = raw_out.resolve()
    mpath = _manifest_path(out)
    kind = _url_kind(database_url)
    if kind == "":
        raise ValueError(
            f"Unsupported DATABASE_URL scheme '{_url_scheme(database_url)}' "
            "for physical backup")
    if out.is_dir() or mpath.is_dir():
        raise ValueError("Backup output/manifest path is a directory")
    if out.name.endswith((".manifest.json", ".pre_restore.bak", ".pre_restore.pgdump")):
        raise ValueError(
            "Backup output must not use a reserved manifest/safety-snapshot name")
    _guard_distinct([("backup output", out, "backup manifest", mpath)])

    sqlite_src = resolve_sqlite_path(database_url) if kind == "sqlite" else None
    if kind == "sqlite" and sqlite_src is None:
        raise ValueError("Cannot back up an in-memory SQLite database")
    if sqlite_src is not None:
        if not sqlite_src.exists():
            raise FileNotFoundError(f"SQLite source database not found: {sqlite_src}")
        if not sqlite_src.is_file():
            raise ValueError(f"SQLite source is not a regular file: {sqlite_src}")
        protected = [("live database", sqlite_src)] + [
            ("live database sidecar", p) for p in _sidecar_paths(sqlite_src)]
        for label, path in protected:
            _guard_distinct([("backup output", out, label, path),
                             ("backup manifest", mpath, label, path)])
    for label, path in _artifact_paths().items():
        if path.exists():
            _guard_distinct([("backup output", out, f"{label} file", path),
                             ("backup manifest", mpath, f"{label} file", path)])
    # Collision guards run before this so backing up onto the live DB (or
    # its manifest-collision path) reports the collision, not mere existence.
    if not force and (out.exists() or mpath.exists()):
        raise FileExistsError(
            f"Backup already exists: {out} (pass force=True / --force to replace it)")

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_backup = _make_temp(out.parent, ".bak_", ".tmp")
    try:
        if sqlite_src is not None:
            _sqlite_copy(sqlite_src, tmp_backup, src_readonly=False)
            # Inventory the snapshot itself, not the live DB: counts taken
            # before the copy can diverge under concurrent writes.
            inventory = _sqlite_inventory(tmp_backup)
            fmt = "sqlite_online_backup"
        else:
            fmt = "pg_dump_custom"
            with _pg_snapshot_inventory(database_url) as (inventory, snapshot):
                _pg_dump_to(database_url, tmp_backup, snapshot)
            os.chmod(tmp_backup, 0o600)
            _fsync_file(tmp_backup)
        if not inventory["table_counts"]:
            raise ValueError(
                "Refusing to back up an empty database (no tables); "
                "such a backup would not be restorable")
        if tmp_backup.stat().st_size <= 0:
            raise RuntimeError("Backup produced an empty file")
        artifacts = _artifact_paths()
        warnings = []
        if inventory["schema_revision"] == "unversioned":
            warnings.append("schema_revision is unversioned")
        manifest = {
            "created_at_utc": _utcnow_iso(),
            "backup_file": out.name,
            "format": fmt,
            "sha256": _sha256_file(tmp_backup),
            "size_bytes": tmp_backup.stat().st_size,
            # Model/threshold artifacts are part of a restorable deployment;
            # record their digests so verify/restore can detect a mismatch.
            "model_sha256": _sha256_file(artifacts["model"])
            if artifacts["model"].exists() else None,
            "thresholds_sha256": _sha256_file(artifacts["thresholds"])
            if artifacts["thresholds"].exists() else None,
            "warnings": warnings,
            **inventory,
        }
        _commit_backup_pair(tmp_backup, manifest, out, mpath)
        return manifest
    finally:
        tmp_backup.unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Verify
# --------------------------------------------------------------------------

def verify_backup(backup_path: Path | str, *,
                  allow_schema_mismatch: bool = False,
                  allow_model_mismatch: bool = False) -> Dict[str, Any]:
    """
    Validates backup presence, SHA-256 digest against manifest, manifest
    field sanity, schema revision, model/threshold digests, and internal DB
    integrity. Raises ValueError / RuntimeError on corruption or mismatch.
    """
    bpath = Path(backup_path).resolve()
    mpath = _manifest_path(bpath)
    if not bpath.exists():
        raise FileNotFoundError(f"Backup file not found: {bpath}")
    if bpath.is_dir() or mpath.is_dir():
        raise ValueError("Backup/manifest path is a directory")
    if not mpath.exists():
        raise FileNotFoundError(f"Backup manifest not found: {mpath}")
    if not bpath.is_file() or not mpath.is_file():
        raise ValueError("Backup/manifest path is not a regular file")
    _guard_distinct([("backup file", bpath, "backup manifest", mpath)])

    manifest = _load_manifest(mpath)
    recorded_sha = manifest.get("sha256")
    if not (isinstance(recorded_sha, str) and _HEX64.match(recorded_sha)):
        raise ValueError("Manifest sha256 must be a SHA-256 hex digest")
    actual_sha = _sha256_file(bpath)
    if not hmac.compare_digest(actual_sha, recorded_sha):
        raise ValueError(
            f"Backup checksum mismatch for {bpath.name}: expected {recorded_sha}, "
            f"got {actual_sha}")
    _validate_manifest_fields(manifest, bpath)
    warnings = _check_schema_and_artifacts(
        manifest, allow_schema_mismatch=allow_schema_mismatch,
        allow_model_mismatch=allow_model_mismatch)

    fmt = manifest["format"]
    if fmt == "sqlite_online_backup":
        conn = _sqlite_ro_connect(bpath)
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity or str(integrity[0]).lower() != "ok":
                raise RuntimeError(f"SQLite backup integrity_check failed: {integrity}")
            fk = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk:
                raise RuntimeError(
                    f"SQLite backup foreign_key_check found {len(fk)} violation(s)")
        finally:
            conn.close()
        inv = _sqlite_inventory(bpath)
        if not inv["table_counts"]:
            raise ValueError("SQLite backup is empty (no tables)")
        if inv["table_counts"] != manifest["table_counts"]:
            raise ValueError("SQLite backup table counts do not match manifest.")
        if inv["schema_revision"] != manifest["schema_revision"]:
            raise ValueError(
                f"SQLite backup schema revision {inv['schema_revision']!r} does "
                f"not match manifest {manifest['schema_revision']!r}.")
    elif fmt == "pg_dump_custom":
        pg_restore_bin = _which_or_raise("pg_restore", "PostgreSQL backup verification")
        proc = _run_pg([pg_restore_bin, "--list", str(bpath)], capture_stdout=True)
        toc_tables = _parse_pg_toc_tables(proc.stdout or "")
        if not toc_tables:
            raise RuntimeError(
                "pg_restore --list found no TABLE DATA entries; "
                "dump does not look like a restorable database backup")
        missing = sorted(set(manifest["table_counts"]) - toc_tables)
        if missing:
            raise ValueError(
                f"PostgreSQL dump TOC is missing table(s) from manifest: {missing}")
        warnings.append(
            "PostgreSQL verify checked checksum, manifest and dump TOC only; "
            "data pages are validated at restore time by row-count checks")
    else:  # pragma: no cover - _validate_manifest_fields already rejects
        raise ValueError(f"Unknown backup format: {fmt!r}")

    return {
        "verified": True,
        "backup_file": str(bpath),
        "format": fmt,
        "sha256": actual_sha,
        "schema_revision": manifest["schema_revision"],
        "table_counts": manifest["table_counts"],
        "warnings": warnings,
    }


def _parse_pg_toc_tables(listing: str) -> set[str]:
    """Table names with TABLE DATA entries in ``pg_restore --list`` output."""
    tables: set[str] = set()
    for line in listing.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        # e.g. "102; 0 16384 TABLE DATA public t owner"
        m = re.match(r"^\d+;\s+\d+\s+\d+\s+TABLE DATA\s+(\S+)\s+(\S+)\s+", line)
        if m:
            tables.add(m.group(2).strip('"'))
    return tables


# --------------------------------------------------------------------------
# Restore
# --------------------------------------------------------------------------

def restore_database(backup_path: Path | str, target_database_url: str, *,
                     allow_schema_mismatch: bool = False,
                     allow_model_mismatch: bool = False) -> Dict[str, Any]:
    """
    Verifies a backup first, snapshots the current target DB for rollback
    safety, restores the backup cleanly, and confirms restored table counts
    and schema revision match the manifest. Any failure after the safety
    snapshot rolls the target back to its pre-restore state.
    """
    bpath = Path(backup_path).resolve()
    mpath = _manifest_path(bpath)
    kind = _url_kind(target_database_url)
    if kind == "":
        raise ValueError(
            f"Unsupported target DATABASE_URL scheme "
            f"'{_url_scheme(target_database_url)}' for restore")
    if not bpath.exists() or not mpath.exists():
        raise FileNotFoundError(f"Backup or manifest not found: {bpath}")
    manifest = _load_manifest(mpath)
    fmt = manifest.get("format")
    if fmt not in _KNOWN_FORMATS:
        raise ValueError(f"Unknown or missing backup format in manifest: {fmt!r}")
    if _KNOWN_FORMATS[fmt] != kind:
        raise ValueError(
            f"Cross-format restore refused: backup format {fmt!r} cannot be "
            f"restored into a {kind} target")
    if kind == "sqlite":
        return _restore_sqlite(bpath, mpath, manifest, target_database_url,
                               allow_schema_mismatch, allow_model_mismatch)
    return _restore_pg(bpath, mpath, manifest, target_database_url,
                       allow_schema_mismatch, allow_model_mismatch)


def _restore_sqlite(bpath: Path, mpath: Path, manifest: Dict[str, Any],
                    target_url: str, allow_schema: bool,
                    allow_model: bool) -> Dict[str, Any]:
    sqlite_dst = resolve_sqlite_path(target_url)
    if sqlite_dst is None:
        raise ValueError("Cannot restore into an in-memory SQLite database")
    safety_path = Path(f"{sqlite_dst}.pre_restore.bak")
    # Collision guards BEFORE anything is written or copied (a hardlinked
    # target/backup pair would otherwise hang or destroy the backup).
    protected = [("restore target", sqlite_dst), ("safety snapshot", safety_path)]
    protected += [("restore target sidecar", p) for p in _sidecar_paths(sqlite_dst)]
    for label, path in protected:
        _guard_distinct([("backup file", bpath, label, path),
                         ("backup manifest", mpath, label, path)])
    _guard_distinct([("safety snapshot", safety_path, "restore target", sqlite_dst)])
    for label, path in _artifact_paths().items():
        if path.exists():
            _guard_distinct([("restore target", sqlite_dst, f"{label} file", path),
                             ("safety snapshot", safety_path, f"{label} file", path)])
    if sqlite_dst.is_dir() or safety_path.is_dir():
        raise ValueError("Restore target/safety path is a directory")
    if safety_path.is_symlink():
        raise ValueError("Refusing to write the safety snapshot through a symlink")

    verify_backup(bpath, allow_schema_mismatch=allow_schema,
                  allow_model_mismatch=allow_model)
    sqlite_dst.parent.mkdir(parents=True, exist_ok=True)
    target_existed = sqlite_dst.exists()
    target_mode = stat_mode(sqlite_dst) if target_existed else 0o600

    if target_existed:
        tmp_safety = _make_temp(sqlite_dst.parent, ".safety_", ".tmp")
        try:
            _sqlite_copy(sqlite_dst, tmp_safety, src_readonly=False)
            _atomic_replace(tmp_safety, safety_path)
        finally:
            tmp_safety.unlink(missing_ok=True)

    try:
        tmp_restore = _make_temp(sqlite_dst.parent, ".restore_", ".tmp")
        try:
            _sqlite_copy(bpath, tmp_restore, src_readonly=True)
            inv = _sqlite_inventory(tmp_restore)
            if inv["table_counts"] != manifest["table_counts"] or \
                    inv["schema_revision"] != manifest["schema_revision"]:
                raise RuntimeError(
                    "Restored snapshot inventory mismatch before install: "
                    f"{inv['table_counts']}/{inv['schema_revision']} != "
                    f"{manifest['table_counts']}/{manifest['schema_revision']}")
            os.chmod(tmp_restore, target_mode)
            _fsync_file(tmp_restore)
            # Stale WAL/SHM sidecars must not be replayed onto the new file.
            for sidecar in _sidecar_paths(sqlite_dst):
                sidecar.unlink(missing_ok=True)
            _atomic_replace(tmp_restore, sqlite_dst)
        finally:
            tmp_restore.unlink(missing_ok=True)
        post = collect_db_inventory(target_url)
        if post["table_counts"] != manifest["table_counts"] or \
                post["schema_revision"] != manifest["schema_revision"]:
            raise RuntimeError(
                f"Restored table counts mismatch: {post['table_counts']} != "
                f"{manifest['table_counts']}")
        return {
            "restored": True,
            "target": str(sqlite_dst),
            "safety_backup": str(safety_path) if target_existed else None,
            **post,
        }
    except Exception:
        # Roll back to the pre-restore state.
        try:
            if target_existed and safety_path.exists():
                tmp_rb = _make_temp(sqlite_dst.parent, ".rollback_", ".tmp")
                try:
                    _sqlite_copy(safety_path, tmp_rb, src_readonly=True)
                    os.chmod(tmp_rb, target_mode)
                    _fsync_file(tmp_rb)
                    for sidecar in _sidecar_paths(sqlite_dst):
                        sidecar.unlink(missing_ok=True)
                    _atomic_replace(tmp_rb, sqlite_dst)
                finally:
                    tmp_rb.unlink(missing_ok=True)
            elif not target_existed:
                sqlite_dst.unlink(missing_ok=True)
                for sidecar in _sidecar_paths(sqlite_dst):
                    sidecar.unlink(missing_ok=True)
        except Exception as rb_exc:
            raise RuntimeError(
                f"Restore failed and rollback also failed ({rb_exc}); "
                f"safety snapshot retained at {safety_path}") from None
        raise


def stat_mode(path: Path) -> int:
    import stat as _stat
    return _stat.S_IMODE(path.stat().st_mode)


def _restore_pg(bpath: Path, mpath: Path, manifest: Dict[str, Any],
                target_url: str, allow_schema: bool,
                allow_model: bool) -> Dict[str, Any]:
    safety_path = Path(f"{bpath}.pre_restore.pgdump")
    _guard_distinct([("backup file", bpath, "safety snapshot", safety_path),
                     ("backup manifest", mpath, "safety snapshot", safety_path)])
    if safety_path.is_dir() or safety_path.is_symlink():
        raise ValueError("Refusing to write the safety snapshot through a symlink/dir")
    pg_restore_bin = _which_or_raise("pg_restore", "PostgreSQL restore")
    verify_backup(bpath, allow_schema_mismatch=allow_schema,
                  allow_model_mismatch=allow_model)
    env, dbname = _pg_env(target_url)
    secrets = _url_secrets(target_url)

    # Safety snapshot of the current target (inventory + dump, one snapshot)
    # BEFORE anything destructive. The target database must already exist.
    tmp_safety = _make_temp(bpath.parent, ".safety_", ".tmp")
    try:
        with _pg_snapshot_inventory(target_url) as (pre_inv, snapshot):
            _pg_dump_to(target_url, tmp_safety, snapshot)
        os.chmod(tmp_safety, 0o600)
        _fsync_file(tmp_safety)
        _atomic_replace(tmp_safety, safety_path)
    finally:
        tmp_safety.unlink(missing_ok=True)

    def _pg_restore(dump: Path) -> None:
        try:
            _run_pg([pg_restore_bin, "--clean", "--if-exists", "--no-owner",
                     "--single-transaction", "--exit-on-error",
                     f"--dbname={dbname}", str(dump)],
                    env=env, secrets=secrets)
        except RuntimeError as exc:
            if not _is_txn_timeout_mismatch(exc):
                raise
            # Client >= 17 restoring into a <= 16 server: the failed
            # single-transaction restore applied nothing, so retry with
            # the incompatible SET line filtered out of the SQL stream.
            _pg_restore_filtered(pg_restore_bin, dump, env, dbname, secrets)

    try:
        _pg_restore(bpath)
        post = collect_db_inventory(target_url)
        if post["table_counts"] != manifest["table_counts"] or \
                post["schema_revision"] != manifest["schema_revision"]:
            raise RuntimeError(
                f"Restored table counts mismatch: {post['table_counts']} != "
                f"{manifest['table_counts']}")
        return {"restored": True, "target": "postgresql",
                "safety_backup": str(safety_path), **post}
    except Exception:
        # Roll back from the safety snapshot, then confirm counts.
        try:
            if pre_inv["table_counts"]:
                _pg_restore(safety_path)
            else:
                _drop_pg_tables(target_url, sorted(manifest["table_counts"]))
            rolled = collect_db_inventory(target_url)
            if rolled["table_counts"] != pre_inv["table_counts"]:
                raise RuntimeError(
                    f"rollback counts {rolled['table_counts']} != "
                    f"pre-restore {pre_inv['table_counts']}")
        except Exception as rb_exc:
            raise RuntimeError(_redact(
                f"Restore failed and rollback also failed ({rb_exc}); "
                f"safety snapshot retained at {safety_path}", *secrets)) from None
        raise


def _drop_pg_tables(database_url: str, tables: list[str]) -> None:
    """Rollback helper for a previously-empty target DB."""
    eng = create_engine(database_url.replace("postgres://", "postgresql+psycopg://", 1) if database_url.startswith("postgres://") else database_url, echo=False)
    try:
        with eng.begin() as conn:
            for tbl in tables:
                conn.execute(text(f"DROP TABLE IF EXISTS {_quote_ident(tbl)} CASCADE"))
            conn.execute(text("DROP TABLE IF EXISTS alembic_version CASCADE"))
    except Exception as exc:
        raise RuntimeError(_redact(
            f"Rollback table drop failed: {exc}",
            *_url_secrets(database_url))) from None
    finally:
        eng.dispose()


# --------------------------------------------------------------------------
# Prune
# --------------------------------------------------------------------------

def _prune_candidate(path: Path) -> Optional[Tuple[datetime, Dict[str, Any]]]:
    """(created_at, manifest) if path is a fully validated backup, else None.

    Eligibility requires: regular non-symlink file with a single link, a
    regular non-symlink manifest, known format, manifest naming matching the
    file, valid fields/counts, and a matching SHA-256 checksum. Anything
    else (unrelated files, dirs, symlinks, hardlinks, corrupt pairs) is
    never deleted by prune.
    """
    if path.is_symlink() or not path.is_file():
        return None
    if path.name.endswith(".manifest.json") or path.name.endswith(".pre_restore.bak") \
            or path.name.endswith(".pre_restore.pgdump"):
        return None
    try:
        if path.stat().st_nlink > 1:
            return None
    except OSError:
        return None
    mpath = _manifest_path(path)
    if mpath.is_symlink() or not mpath.is_file():
        return None
    try:
        if mpath.stat().st_nlink > 1:
            return None
        manifest = _load_manifest(mpath)
        recorded_sha = manifest.get("sha256")
        if not (isinstance(recorded_sha, str) and _HEX64.match(recorded_sha)):
            return None
        if not hmac.compare_digest(_sha256_file(path), recorded_sha):
            return None
        _validate_manifest_fields(manifest, path)
        created = datetime.fromisoformat(
            manifest["created_at_utc"].replace("Z", "+00:00"))
    except (ValueError, OSError):
        return None
    return created, manifest


def _orphan_manifests(directory: Path) -> list[Path]:
    """Manifests whose backup file is gone (crash leftovers), strictly matched."""
    orphans = []
    for mpath in sorted(directory.glob("*.manifest.json")):
        if mpath.is_symlink() or not mpath.is_file():
            continue
        backup = Path(str(mpath)[: -len(".manifest.json")])
        if backup.exists() or backup.is_symlink():
            continue
        try:
            if mpath.stat().st_nlink > 1:
                continue
            manifest = _load_manifest(mpath)
        except (ValueError, OSError):
            continue
        if manifest.get("format") in _KNOWN_FORMATS and \
                manifest.get("backup_file") == backup.name:
            orphans.append(mpath)
    return orphans


def prune_backups(directory: Path | str, keep: int, *, dry_run: bool = False,
                  allow_schema_mismatch: bool = False,
                  allow_model_mismatch: bool = False) -> list[str]:
    """Delete oldest verified backups beyond ``keep`` newest.

    Ordering is by manifest ``created_at_utc``, never mtime. Only fully
    validated backup+manifest pairs are eligible; the newest survivor is
    fully verified before anything is deleted. With ``dry_run`` the list of
    paths that would be removed is returned and nothing is touched.
    """
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise ValueError("keep must be >= 1")
    directory = Path(directory)
    if not directory.is_dir():
        raise FileNotFoundError(f"Backup directory not found: {directory}")
    candidates: list[Tuple[datetime, str, Path]] = []
    for path in directory.iterdir():
        found = _prune_candidate(path)
        if found is not None:
            created, _manifest = found
            candidates.append((created, path.name, path))
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    # Corrupt backups must not consume keep slots: fully verify each
    # candidate; failures are ineligible and never deleted/counted.
    if candidates:
        # Newest must verify or prune refuses entirely (existing safety).
        verify_backup(candidates[0][2], allow_schema_mismatch=allow_schema_mismatch,
                      allow_model_mismatch=allow_model_mismatch)
    verified_candidates = []
    for cand in candidates:
        try:
            verify_backup(cand[2], allow_schema_mismatch=allow_schema_mismatch,
                          allow_model_mismatch=allow_model_mismatch)
            verified_candidates.append(cand)
        except Exception:
            continue
    candidates = verified_candidates
    to_delete = [path for _c, _n, path in candidates[keep:]]
    orphans = _orphan_manifests(directory) if candidates else []
    if to_delete:
        # Never prune older backups unless the newest survivor verifies.
        verify_backup(candidates[0][2],
                      allow_schema_mismatch=allow_schema_mismatch,
                      allow_model_mismatch=allow_model_mismatch)
    removed: list[str] = []
    for old in to_delete:
        removed.append(str(old))
        if not dry_run:
            # Backup first, manifest second: a crash leaves an orphan
            # manifest (cleaned by a later prune), never an orphan backup
            # that verify/prune can no longer see.
            old.unlink()
            _manifest_path(old).unlink(missing_ok=True)
            _fsync_dir(directory)
    for orphan in orphans:
        removed.append(str(orphan))
        if not dry_run:
            orphan.unlink(missing_ok=True)
            _fsync_dir(directory)
    return removed


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="SentinelTrace DB Backup, Verification, and Restore Tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bak = sub.add_parser("backup", help="Create verified database backup snapshot + manifest")
    p_bak.add_argument("--database-url", default=os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db"))
    p_bak.add_argument("--output", required=True)
    p_bak.add_argument("--force", action="store_true",
                       help="Replace an existing backup/manifest pair")

    p_ver = sub.add_parser("verify", help="Verify backup SHA-256 checksum and DB integrity")
    p_ver.add_argument("--backup", required=True)
    p_ver.add_argument("--allow-schema-mismatch", action="store_true")
    p_ver.add_argument("--allow-model-mismatch", action="store_true")

    p_res = sub.add_parser("restore", help="Verify and restore backup into target database")
    p_res.add_argument("--backup", required=True)
    p_res.add_argument("--database-url", default=os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db"))
    p_res.add_argument("--yes", action="store_true", help="Confirm destructive overwrite of target DB")
    p_res.add_argument("--allow-schema-mismatch", action="store_true")
    p_res.add_argument("--allow-model-mismatch", action="store_true")

    p_prune = sub.add_parser("prune", help="Delete oldest verified backups beyond --keep newest")
    p_prune.add_argument("--dir", required=True)
    p_prune.add_argument("--keep", type=int, required=True)
    p_prune.add_argument("--dry-run", action="store_true",
                         help="List what would be removed without deleting")
    p_prune.add_argument("--allow-schema-mismatch", action="store_true")
    p_prune.add_argument("--allow-model-mismatch", action="store_true")

    args = parser.parse_args(argv)
    secrets = tuple(filter(None, [
        *_url_secrets(getattr(args, "database_url", "") or ""),
        *_url_secrets(os.getenv("DATABASE_URL", "")),
    ]))
    try:
        if args.command == "backup":
            res = backup_database(args.database_url, Path(args.output), force=args.force)
            print(json.dumps(res, indent=2))
        elif args.command == "verify":
            res = verify_backup(Path(args.backup),
                                allow_schema_mismatch=args.allow_schema_mismatch,
                                allow_model_mismatch=args.allow_model_mismatch)
            print(json.dumps(res, indent=2))
        elif args.command == "restore":
            if not args.yes:
                raise SystemExit("Refusing to restore without --yes confirmation flag.")
            res = restore_database(Path(args.backup), args.database_url,
                                   allow_schema_mismatch=args.allow_schema_mismatch,
                                   allow_model_mismatch=args.allow_model_mismatch)
            print(json.dumps(res, indent=2))
        elif args.command == "prune":
            removed = prune_backups(Path(args.dir), args.keep, dry_run=args.dry_run,
                                    allow_schema_mismatch=args.allow_schema_mismatch,
                                    allow_model_mismatch=args.allow_model_mismatch)
            print(json.dumps({"removed": removed, "dry_run": args.dry_run}, indent=2))
    except SystemExit:
        raise
    except Exception as exc:
        print(json.dumps({"error": _redact(str(exc), *secrets)}), file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
