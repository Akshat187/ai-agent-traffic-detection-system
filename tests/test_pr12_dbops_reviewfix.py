"""PR #12 review fixes P2-6..P2-10 for scripts/db_ops.py.

Covers same-file/hardlink collisions, atomic 0600 backup+manifest pairs,
strict manifest/schema/model verification, PostgreSQL credential handling
(fake pg_dump/pg_restore binaries), cross-format refusal, PG safety-snapshot
rollback, and verified-only pruning.
"""
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from scripts import db_ops
from scripts.db_ops import backup_database, prune_backups, restore_database, verify_backup

ROOT = Path(__file__).resolve().parent.parent
HEAD = "0009_shadow_gate_decisions"
SENTINEL_PASS = "SENTINELPASS-do-not-leak"


@pytest.fixture(autouse=True)
def _model_files(tmp_path, monkeypatch):
    model = tmp_path / "model.joblib"
    model.write_bytes(b"model-bytes")
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text('{"t": 0.5}', encoding="utf-8")
    monkeypatch.setenv("MODEL_PATH", str(model))
    monkeypatch.setenv("THRESHOLDS_PATH", str(thresholds))
    return model, thresholds

def _assert_private_mode(path):
    """POSIX backups must be exactly 0600. NTFS has no POSIX mode bits
    (Python reports 0666 regardless of ACLs), so on Windows only assert
    the file exists and is a regular file; Linux checks stay strict."""
    mode = stat.S_IMODE(Path(path).stat().st_mode)
    if os.name == "nt":
        assert Path(path).is_file()
        assert mode in (0o600, 0o666)
    else:
        assert mode == 0o600


def _make_db(path: Path, rows: int = 3, schema: str | None = None) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    conn.executemany("INSERT INTO t VALUES (?,?)", [(i, str(i)) for i in range(rows)])
    if schema is not None:
        conn.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
        conn.execute("INSERT INTO alembic_version VALUES (?)", (schema,))
    conn.commit()
    conn.close()
    return f"sqlite:///{path}"


def _rows(path: Path) -> int:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return conn.execute("SELECT COUNT(*) FROM t").fetchone()[0]
    finally:
        conn.close()


def _tamper_manifest(backup: Path, **changes) -> dict:
    mpath = Path(f"{backup}.manifest.json")
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    for key, value in changes.items():
        if value is ...:
            manifest.pop(key, None)
        else:
            manifest[key] = value
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


# ---------------------------------------------------------------- P2-6/P2-10 backup collisions, atomic pair, perms

def test_backup_refuses_overwrite_without_force_and_pair_is_0600(tmp_path):
    url = _make_db(tmp_path / "src.db", 3)
    bak = tmp_path / "backups" / "b.db"
    backup_database(url, bak)
    _assert_private_mode(bak)
    _assert_private_mode(Path(f"{bak}.manifest.json"))
    before = bak.read_bytes()
    with pytest.raises((ValueError, FileExistsError)):
        backup_database(url, bak)
    assert bak.read_bytes() == before
    backup_database(url, bak, force=True)
    assert verify_backup(bak)["verified"] is True


def test_backup_manifest_collision_does_not_truncate_live_db(tmp_path):
    # Live DB literally named foo.manifest.json; backup --output foo must refuse.
    live = tmp_path / "foo.manifest.json"
    url = _make_db(live, 5)
    with pytest.raises(ValueError):
        backup_database(url, tmp_path / "foo")
    assert _rows(live) == 5


def test_backup_output_hardlinked_to_live_db_refused(tmp_path):
    src = tmp_path / "src.db"
    url = _make_db(src, 4)
    out = tmp_path / "out.db"
    os.link(src, out)
    with pytest.raises(ValueError):
        backup_database(url, out, force=True)
    assert _rows(src) == 4


def test_backup_output_symlink_refused(tmp_path):
    url = _make_db(tmp_path / "src.db", 2)
    elsewhere = tmp_path / "elsewhere.db"
    elsewhere.write_bytes(b"keep me")
    out = tmp_path / "out.db"
    try:
        out.symlink_to(elsewhere)
    except OSError:
        pytest.skip("symlink creation requires privilege on this Windows host")
    with pytest.raises(ValueError):
        backup_database(url, out, force=True)
    assert elsewhere.read_bytes() == b"keep me"


def test_sqlite_backup_timeout_leaves_no_output_and_source_intact(tmp_path, monkeypatch):
    src = tmp_path / "src.db"
    url = _make_db(src, 50)
    monkeypatch.setattr(db_ops, "_SQLITE_BACKUP_TIMEOUT_SECONDS", -1)
    out = tmp_path / "out.db"
    with pytest.raises((TimeoutError, RuntimeError)):
        backup_database(url, out)
    assert not out.exists()
    assert not Path(f"{out}.manifest.json").exists()
    assert _rows(src) == 50


def test_backup_reserved_suffix_and_restore_onto_model_refused(tmp_path, _model_files):
    url = _make_db(tmp_path / "src.db", 2)
    with pytest.raises(ValueError):
        backup_database(url, tmp_path / "x.manifest.json")
    with pytest.raises(ValueError):
        backup_database(url, tmp_path / "x.pre_restore.bak")
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    with pytest.raises(ValueError):
        restore_database(bak, f"sqlite:///{_model_files[0]}")
    assert _model_files[0].read_bytes() == b"model-bytes"


def test_empty_sqlite_db_backup_refused(tmp_path):
    src = tmp_path / "empty.db"
    sqlite3.connect(src).close()
    with pytest.raises(ValueError):
        backup_database(f"sqlite:///{src}", tmp_path / "out.db")
    assert not (tmp_path / "out.db").exists()


def test_weird_table_names_are_escaped_in_inventory(tmp_path):
    src = tmp_path / "src.db"
    conn = sqlite3.connect(src)
    conn.execute('CREATE TABLE "weird""name" (id INTEGER)')
    conn.execute('CREATE TABLE "a b" (id INTEGER)')
    conn.execute('INSERT INTO "weird""name" VALUES (1), (2)')
    conn.commit(); conn.close()
    bak = tmp_path / "b.db"
    manifest = backup_database(f"sqlite:///{src}", bak)
    assert manifest["table_counts"] == {'weird"name': 2, "a b": 0}
    assert verify_backup(bak)["verified"] is True


# ---------------------------------------------------------------- P2-7 verify strictness

@pytest.mark.parametrize("changes", [
    {"format": "unknown_evil"},
    {"format": ...},
    {"format": None},
    {"dialect": "postgresql"},
    {"backup_file": "other.db"},
    {"created_at_utc": "not-a-date"},
    {"created_at_utc": 12345},
    {"size_bytes": "123"},
    {"size_bytes": 999999},
    {"table_counts": {}},
    {"table_counts": {"t": "3"}},
    {"table_counts": {"t": True}},
    {"table_counts": {"t": -1}},
    {"table_counts": {"t": 999}},
    {"schema_revision": "tampered"},
    {"schema_revision": 42},
    {"model_sha256": "0" * 64},
    {"thresholds_sha256": "0" * 64},
    {"model_sha256": "not-hex"},
    {"sha256": "0" * 64},
])
def test_verify_rejects_tampered_manifest(tmp_path, changes):
    url = _make_db(tmp_path / "src.db", 3)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    _tamper_manifest(bak, **changes)
    with pytest.raises((ValueError, RuntimeError)):
        verify_backup(bak)


def test_verify_schema_revision_compared_to_current_head(tmp_path):
    url = _make_db(tmp_path / "src.db", 3, schema="0001_initial_schema")
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    with pytest.raises(ValueError, match="schema"):
        verify_backup(bak)
    assert verify_backup(bak, allow_schema_mismatch=True)["verified"] is True


def test_verify_head_schema_and_model_hash_pass(tmp_path):
    url = _make_db(tmp_path / "src.db", 3, schema=HEAD)
    bak = tmp_path / "b.db"
    manifest = backup_database(url, bak)
    assert manifest["schema_revision"] == HEAD
    result = verify_backup(bak)
    assert result["verified"] is True
    assert result["schema_revision"] == HEAD


def test_verify_model_file_changed_after_backup_fails(tmp_path, _model_files):
    url = _make_db(tmp_path / "src.db", 3)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    _model_files[0].write_bytes(b"different model")
    with pytest.raises(ValueError, match="model"):
        verify_backup(bak)
    assert verify_backup(bak, allow_model_mismatch=True)["verified"] is True


def test_verify_sqlite_opens_read_only(tmp_path, monkeypatch):
    url = _make_db(tmp_path / "src.db", 3)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    seen = []
    real_connect = sqlite3.connect

    def spy(*args, **kwargs):
        seen.append((args, kwargs))
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(db_ops.sqlite3, "connect", spy)
    before = hashlib.sha256(bak.read_bytes()).hexdigest()
    assert verify_backup(bak)["verified"] is True
    assert hashlib.sha256(bak.read_bytes()).hexdigest() == before
    assert any("mode=ro" in str(args) for args, _ in seen), seen
    assert not Path(f"{bak}-wal").exists()
    assert not Path(f"{bak}-shm").exists()


def test_empty_backup_file_fails_verify(tmp_path):
    bak = tmp_path / "empty.db"
    sqlite3.connect(bak).close()
    manifest = {
        "created_at_utc": "2026-12-12T00:00:00+00:00",
        "backup_file": bak.name,
        "format": "sqlite_online_backup",
        "dialect": "sqlite",
        "sha256": hashlib.sha256(bak.read_bytes()).hexdigest(),
        "size_bytes": bak.stat().st_size,
        "schema_revision": "unversioned",
        "table_counts": {},
        "model_sha256": None,
        "thresholds_sha256": None,
    }
    Path(f"{bak}.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError):
        verify_backup(bak)


# ---------------------------------------------------------------- restore guards / drill / rollback

def test_restore_safety_collision_does_not_destroy_backup(tmp_path):
    url = _make_db(tmp_path / "src.db", 7)
    target = tmp_path / "live.db"
    _make_db(target, 1)
    # Backup literally named <target>.pre_restore.bak (renamed after creation;
    # backup_database itself refuses to create reserved names).
    created = tmp_path / "created.db"
    backup_database(url, created)
    bak = tmp_path / "live.db.pre_restore.bak"
    created.rename(bak)
    Path(f"{created}.manifest.json").rename(Path(f"{bak}.manifest.json"))
    _tamper_manifest(bak, backup_file=bak.name)
    with pytest.raises(ValueError):
        restore_database(bak, f"sqlite:///{target}")
    assert _rows(bak) == 7
    assert _rows(target) == 1


def test_restore_target_hardlinked_to_backup_refused_not_hang(tmp_path):
    url = _make_db(tmp_path / "src.db", 7)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    target = tmp_path / "live.db"
    os.link(bak, target)
    with pytest.raises(ValueError):
        restore_database(bak, f"sqlite:///{target}")
    assert _rows(bak) == 7


def test_restore_manifest_hardlinked_to_target_refused(tmp_path):
    url = _make_db(tmp_path / "src.db", 7)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    target = tmp_path / "live.db"
    os.link(Path(f"{bak}.manifest.json"), target)
    with pytest.raises(ValueError):
        restore_database(bak, f"sqlite:///{target}")


def test_local_restore_drill_and_safety_snapshot(tmp_path):
    url = _make_db(tmp_path / "src.db", 7, schema=HEAD)
    bak = tmp_path / "backups" / "b.db"
    backup_database(url, bak)
    target = tmp_path / "live.db"
    _make_db(target, 1, schema=HEAD)
    result = restore_database(bak, f"sqlite:///{target}")
    assert result["restored"] is True
    assert result["table_counts"] == {"t": 7}
    assert _rows(target) == 7
    safety = Path(f"{target}.pre_restore.bak")
    assert safety.exists()
    _assert_private_mode(safety)
    assert _rows(safety) == 1


def test_restore_rolls_back_on_post_count_mismatch(tmp_path, monkeypatch):
    url = _make_db(tmp_path / "src.db", 7)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    target = tmp_path / "live.db"
    _make_db(target, 1)
    real_inventory = db_ops.collect_db_inventory
    calls = {"n": 0}

    def flaky(database_url):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"dialect": "sqlite", "schema_revision": "unversioned",
                    "table_counts": {"t": 999}}
        return real_inventory(database_url)

    monkeypatch.setattr(db_ops, "collect_db_inventory", flaky)
    with pytest.raises(RuntimeError, match="mismatch"):
        restore_database(bak, f"sqlite:///{target}")
    assert _rows(target) == 1


def test_cross_format_restore_refused_both_ways(tmp_path, fake_pg):
    url = _make_db(tmp_path / "src.db", 3)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    with pytest.raises(ValueError, match="format|PostgreSQL|SQLite"):
        restore_database(bak, f"postgresql://user:{SENTINEL_PASS}@127.0.0.1:1/db")
    pg_bak = _make_pg_backup(tmp_path)
    target = tmp_path / "live.db"
    _make_db(target, 1)
    with pytest.raises(ValueError, match="format|PostgreSQL|SQLite"):
        restore_database(pg_bak, f"sqlite:///{target}")
    assert _rows(target) == 1
    # pg_restore must not have been invoked for the SQLite backup at all.
    log = fake_pg.read_log()
    assert all("b.db" not in " ".join(entry["argv"]) for entry in log)


def test_unsupported_url_error_never_echoes_password(tmp_path):
    with pytest.raises(ValueError) as exc:
        backup_database(f"mysql://user:{SENTINEL_PASS}@127.0.0.1:1/db", tmp_path / "o.db")
    assert SENTINEL_PASS not in str(exc.value)
    url = _make_db(tmp_path / "src.db", 1)
    bak = tmp_path / "b.db"
    backup_database(url, bak)
    with pytest.raises(ValueError) as exc2:
        restore_database(bak, f"mysql://user:{SENTINEL_PASS}@127.0.0.1:1/db")
    assert SENTINEL_PASS not in str(exc2.value)


# ---------------------------------------------------------------- P2-8/P2-9 PostgreSQL via fake binaries

FAKE_PG_SCRIPT = r'''
import json, os, sys
log = os.environ.get("FAKE_PG_LOG")
entry = {"bin": os.path.basename(sys.argv[0]), "argv": sys.argv[1:],
         "env": {k: os.environ.get(k) for k in
                 ("PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE", "PGSSLMODE")}}
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
mode = os.environ.get("FAKE_PG_MODE", "ok")
name = os.path.basename(sys.argv[0])
if name == "pg_dump":
    if mode == "dump_fail":
        print("pg_dump: error: connection failed password=" + os.environ.get("PGPASSWORD", ""), file=sys.stderr)
        sys.exit(1)
    out = [a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--file=")][0]
    with open(out, "wb") as fh:
        fh.write(b"PGDMP-fake-dump")
elif name == "pg_restore":
    if "--list" in sys.argv:
        print("; TOC")
        print("101; 1259 16384 TABLE public t owner")
        print("102; 0 16384 TABLE DATA public t owner")
        print("103; 1259 16385 TABLE public alembic_version owner")
    elif mode == "txn_timeout_mismatch" and "--file=-" in sys.argv:
        # SQL stream a >=17 client emits; the identical line later is data.
        sys.stdout.write("SET statement_timeout = 0;\n")
        sys.stdout.write("SET transaction_timeout = 0;\n")
        sys.stdout.write("CREATE TABLE public.t (v text);\n")
        sys.stdout.write("COPY public.t (v) FROM stdin;\n")
        sys.stdout.write("SET transaction_timeout = 0;\n")
        sys.stdout.write("\\\\.\n")
    elif mode == "txn_timeout_mismatch":
        # Native strict restore into a <=16 server dies on the PG17 GUC.
        print('pg_restore: error: could not execute query: ERROR:  '
              'unrecognized configuration parameter "transaction_timeout"',
              file=sys.stderr)
        print("Command was: SET transaction_timeout = 0;", file=sys.stderr)
        sys.exit(1)
    elif mode == "restore_fail_once" and not os.environ.get("FAKE_PG_RESTORED"):
        # First real restore fails; safety rollback (different file) succeeds.
        if any(a.endswith(".pre_restore.pgdump") for a in sys.argv):
            sys.exit(0)
        print("pg_restore: error: boom " + os.environ.get("PGPASSWORD", ""), file=sys.stderr)
        sys.exit(1)
elif name == "psql":
    data = sys.stdin.buffer.read()
    sink = os.environ.get("FAKE_PSQL_STDIN")
    if sink:
        with open(sink, "wb") as fh:
            fh.write(data)
    if mode == "psql_fail":
        print("psql: error: boom " + os.environ.get("PGPASSWORD", ""), file=sys.stderr)
        sys.exit(3)
sys.exit(0)
'''


class FakePg:
    def __init__(self, tmp_path, monkeypatch):
        self.bin_dir = tmp_path / "fakebin"
        self.bin_dir.mkdir()
        for name in ("pg_dump", "pg_restore", "psql"):
            script = self.bin_dir / name
            script.write_text(f"#!{sys.executable}\n" + FAKE_PG_SCRIPT, encoding="utf-8")
            script.chmod(0o755)
        self.log_path = tmp_path / "fake_pg.log"
        monkeypatch.setenv("FAKE_PG_LOG", str(self.log_path))
        monkeypatch.setenv("PATH", f"{self.bin_dir}{os.pathsep}{os.environ['PATH']}")
        self.monkeypatch = monkeypatch

    def read_log(self):
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text().splitlines() if line]


@pytest.fixture
def fake_pg(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("fake pg_dump/pg_restore shebang scripts require POSIX exec")
    return FakePg(tmp_path, monkeypatch)


def _make_pg_backup(tmp_path: Path, counts=None, schema=HEAD) -> Path:
    bak = tmp_path / "pg.dump"
    bak.write_bytes(b"PGDMP-fake-dump")
    manifest = {
        "created_at_utc": "2026-12-12T00:00:00+00:00",
        "backup_file": bak.name,
        "format": "pg_dump_custom",
        "dialect": "postgresql",
        "sha256": hashlib.sha256(bak.read_bytes()).hexdigest(),
        "size_bytes": bak.stat().st_size,
        "schema_revision": schema,
        "table_counts": counts or {"t": 3},
        "model_sha256": None,
        "thresholds_sha256": None,
    }
    Path(f"{bak}.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return bak


def _pg_url():
    return f"postgresql://dbuser:{SENTINEL_PASS}@db.example.internal:5433/sentinel?sslmode=require"


def test_pg_backup_uses_snapshot_and_env_credentials(tmp_path, fake_pg, monkeypatch):
    inventory = {"dialect": "postgresql", "schema_revision": HEAD,
                 "table_counts": {"t": 3}}

    @contextmanager
    def fake_snapshot(database_url):
        yield inventory, "00000003-0000000A-1"

    monkeypatch.setattr(db_ops, "_pg_snapshot_inventory", fake_snapshot)
    out = tmp_path / "backups" / "pg.dump"
    manifest = backup_database(_pg_url(), out)
    assert manifest["format"] == "pg_dump_custom"
    assert manifest["table_counts"] == {"t": 3}
    _assert_private_mode(out)
    _assert_private_mode(Path(f"{out}.manifest.json"))
    (entry,) = [e for e in fake_pg.read_log() if e["bin"] == "pg_dump"]
    argv = " ".join(entry["argv"])
    assert SENTINEL_PASS not in argv
    assert "postgresql://" not in argv
    assert "--snapshot=00000003-0000000A-1" in entry["argv"]
    assert entry["env"]["PGPASSWORD"] == SENTINEL_PASS
    assert entry["env"]["PGHOST"] == "db.example.internal"
    assert entry["env"]["PGPORT"] == "5433"
    assert entry["env"]["PGUSER"] == "dbuser"
    assert entry["env"]["PGDATABASE"] == "sentinel"
    assert entry["env"]["PGSSLMODE"] == "require"


def test_pg_backup_failure_error_is_redacted(tmp_path, fake_pg, monkeypatch):
    inventory = {"dialect": "postgresql", "schema_revision": HEAD,
                 "table_counts": {"t": 3}}

    @contextmanager
    def fake_snapshot(database_url):
        yield inventory, "snap-1"

    monkeypatch.setattr(db_ops, "_pg_snapshot_inventory", fake_snapshot)
    monkeypatch.setenv("FAKE_PG_MODE", "dump_fail")
    out = tmp_path / "pg.dump"
    with pytest.raises(RuntimeError) as exc:
        backup_database(_pg_url(), out)
    assert SENTINEL_PASS not in str(exc.value)
    assert not out.exists()
    assert not Path(f"{out}.manifest.json").exists()


def test_pg_verify_toc_and_warning(tmp_path, fake_pg):
    bak = _make_pg_backup(tmp_path)
    result = verify_backup(bak)
    assert result["verified"] is True
    assert any("TOC" in w for w in result.get("warnings", []))
    (entry,) = fake_pg.read_log()
    assert "--list" in entry["argv"]
    assert SENTINEL_PASS not in " ".join(entry["argv"])


def _mock_pg_restore_inventory(monkeypatch, post_counts_sequence, pre_counts=None):
    inventory = {"dialect": "postgresql", "schema_revision": HEAD,
                 "table_counts": pre_counts or {"t": 1}}

    @contextmanager
    def fake_snapshot(database_url):
        yield inventory, "snap-pre"

    monkeypatch.setattr(db_ops, "_pg_snapshot_inventory", fake_snapshot)
    seq = list(post_counts_sequence)

    def fake_collect(database_url):
        counts = seq.pop(0) if seq else (pre_counts or {"t": 1})
        return {"dialect": "postgresql", "schema_revision": HEAD,
                "table_counts": counts}

    monkeypatch.setattr(db_ops, "collect_db_inventory", fake_collect)


def test_pg_restore_single_transaction_safety_and_success(tmp_path, fake_pg, monkeypatch):
    bak = _make_pg_backup(tmp_path, counts={"t": 3})
    _mock_pg_restore_inventory(monkeypatch, [{"t": 3}])
    result = restore_database(bak, _pg_url())
    assert result["restored"] is True
    assert result["table_counts"] == {"t": 3}
    log = fake_pg.read_log()
    dumps = [e for e in log if e["bin"] == "pg_dump"]
    restores = [e for e in log if e["bin"] == "pg_restore" and "--list" not in e["argv"]]
    assert len(dumps) == 1, "safety snapshot must be taken before restore"
    assert "--snapshot=snap-pre" in dumps[0]["argv"]
    assert len(restores) == 1
    argv = restores[0]["argv"]
    for flag in ("--single-transaction", "--exit-on-error", "--clean", "--if-exists"):
        assert flag in argv
    for entry in log:
        assert SENTINEL_PASS not in " ".join(entry["argv"])
    assert restores[0]["env"]["PGPASSWORD"] == SENTINEL_PASS
    safety = Path(f"{bak}.pre_restore.pgdump")
    assert safety.exists()
    _assert_private_mode(safety)


def test_pg_restore_count_mismatch_rolls_back_from_safety(tmp_path, fake_pg, monkeypatch):
    bak = _make_pg_backup(tmp_path, counts={"t": 3})
    # Post-restore counts wrong, post-rollback counts back to pre-restore.
    _mock_pg_restore_inventory(monkeypatch, [{"t": 999}, {"t": 1}])
    with pytest.raises(RuntimeError, match="mismatch"):
        restore_database(bak, _pg_url())
    restores = [e for e in fake_pg.read_log()
                if e["bin"] == "pg_restore" and "--list" not in e["argv"]]
    assert len(restores) == 2
    assert any(a.endswith(".pre_restore.pgdump") for a in restores[1]["argv"])


def test_pg_restore_failure_rolls_back_and_redacts(tmp_path, fake_pg, monkeypatch):
    bak = _make_pg_backup(tmp_path, counts={"t": 3})
    _mock_pg_restore_inventory(monkeypatch, [{"t": 1}])
    monkeypatch.setenv("FAKE_PG_MODE", "restore_fail_once")
    with pytest.raises(RuntimeError) as exc:
        restore_database(bak, _pg_url())
    assert SENTINEL_PASS not in str(exc.value)
    restores = [e for e in fake_pg.read_log()
                if e["bin"] == "pg_restore" and "--list" not in e["argv"]]
    assert len(restores) == 2
    assert any(a.endswith(".pre_restore.pgdump") for a in restores[1]["argv"])


def test_pg_restore_txn_timeout_mismatch_retries_filtered(tmp_path, fake_pg,
                                                          monkeypatch):
    """Client >=17 into server <=16: strict native restore fails atomically
    on SET transaction_timeout; retry streams SQL via psql with only the
    first exact SET line dropped (identical data line preserved)."""
    bak = _make_pg_backup(tmp_path, counts={"t": 3})
    _mock_pg_restore_inventory(monkeypatch, [{"t": 3}])
    monkeypatch.setenv("FAKE_PG_MODE", "txn_timeout_mismatch")
    psql_stdin = tmp_path / "psql.stdin"
    monkeypatch.setenv("FAKE_PSQL_STDIN", str(psql_stdin))
    result = restore_database(bak, _pg_url())
    assert result["restored"] is True
    log = fake_pg.read_log()
    restores = [e for e in log
                if e["bin"] == "pg_restore" and "--list" not in e["argv"]]
    assert len(restores) == 2
    assert "--single-transaction" in restores[0]["argv"]
    assert "--file=-" in restores[1]["argv"]
    (psql_entry,) = [e for e in log if e["bin"] == "psql"]
    for flag in ("--single-transaction", "--set=ON_ERROR_STOP=1",
                 "--no-psqlrc"):
        assert flag in psql_entry["argv"]
    sql = psql_stdin.read_text(encoding="utf-8")
    # Header SET dropped, identical COPY data line kept exactly once.
    assert sql.count("SET transaction_timeout = 0;") == 1
    assert sql.index("SET transaction_timeout = 0;") > sql.index("COPY")
    assert "SET statement_timeout = 0;" in sql
    for entry in log:
        assert SENTINEL_PASS not in " ".join(entry["argv"])
    assert psql_entry["env"]["PGPASSWORD"] == SENTINEL_PASS


# ---------------------------------------------------------------- P2-10 prune

def _backup_series(tmp_path, n=3):
    url = _make_db(tmp_path / "src.db", 2)
    paths = []
    for i in range(n):
        p = tmp_path / "backups" / f"b{i}.db"
        backup_database(url, p)
        paths.append(p)
    return paths


def test_prune_sorts_by_manifest_created_at_not_mtime(tmp_path):
    paths = _backup_series(tmp_path, 3)
    # Make the oldest backup look newest by mtime.
    os.utime(paths[0], (2_000_000_000, 2_000_000_000))
    removed = prune_backups(tmp_path / "backups", keep=1)
    assert sorted(Path(p).name for p in removed) == ["b0.db", "b1.db"]
    assert paths[2].exists()


def test_prune_dry_run_deletes_nothing(tmp_path):
    paths = _backup_series(tmp_path, 3)
    removed = prune_backups(tmp_path / "backups", keep=1, dry_run=True)
    assert sorted(Path(p).name for p in removed) == ["b0.db", "b1.db"]
    assert all(p.exists() for p in paths)


def test_prune_never_deletes_unverified_or_unrelated_files(tmp_path):
    paths = _backup_series(tmp_path, 2)
    backups = tmp_path / "backups"
    important = backups / "important.db"
    important.write_bytes(b"precious")
    Path(f"{important}.manifest.json").write_text('{"format": "sqlite_online_backup"}')
    notes = backups / "notes.txt"
    notes.write_text("keep")
    removed = prune_backups(backups, keep=1)
    assert [Path(p).name for p in removed] == ["b0.db"]
    assert important.exists()
    assert notes.exists()
    assert paths[1].exists()


def test_prune_retention_not_blocked_when_newest_fails_verification(tmp_path):
    paths = _backup_series(tmp_path, 3)
    _tamper_manifest(paths[2], model_sha256="0" * 64)
    removed = prune_backups(tmp_path / "backups", keep=1)
    # Corrupt newest untouched, one verified survivor kept, oldest pruned.
    assert paths[2].exists() and paths[1].exists()
    assert not paths[0].exists()
    assert [Path(p).name for p in removed] == [paths[0].name]


def test_prune_skips_symlink_and_hardlink_candidates(tmp_path):
    paths = _backup_series(tmp_path, 2)
    backups = tmp_path / "backups"
    # Symlinked copy of the newest backup + copied manifest.
    link = backups / "link.db"
    try:
        link.symlink_to(paths[1])
    except OSError:
        pytest.skip("symlink creation requires privilege on this Windows host")
    Path(f"{link}.manifest.json").write_text(
        Path(f"{paths[1]}.manifest.json").read_text().replace("b1.db", "link.db"))
    # Hardlinked copy of the oldest backup + copied manifest.
    hard = backups / "hard.db"
    os.link(paths[0], hard)
    Path(f"{hard}.manifest.json").write_text(
        Path(f"{paths[0]}.manifest.json").read_text().replace("b0.db", "hard.db"))
    removed = prune_backups(backups, keep=1)
    assert link.exists() and hard.exists()
    assert paths[1].exists()
    assert all(Path(p).name not in {"link.db", "hard.db", "b1.db"} for p in removed)


def test_prune_cleans_orphan_manifest_but_not_orphan_backup(tmp_path):
    paths = _backup_series(tmp_path, 2)
    backups = tmp_path / "backups"
    orphan_manifest = backups / "gone.db.manifest.json"
    orphan_manifest.write_text(
        Path(f"{paths[1]}.manifest.json").read_text().replace("b1.db", "gone.db"))
    removed = prune_backups(backups, keep=2)
    assert not orphan_manifest.exists()
    assert all(p.exists() for p in paths)
    assert any(p.endswith("gone.db.manifest.json") for p in removed)


def test_prune_keep_must_be_positive(tmp_path):
    with pytest.raises(ValueError):
        prune_backups(tmp_path, keep=0)


# ---------------------------------------------------------------- CLI drill

def _cli(*args, env_extra=None):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "db_ops.py"), *args],
        capture_output=True, text=True, cwd=ROOT, env=env, timeout=60)


def test_cli_backup_verify_restore_prune_drill(tmp_path):
    src = tmp_path / "src.db"
    url = _make_db(src, 6, schema=HEAD)
    bak = tmp_path / "backups" / "b.db"
    res = _cli("backup", "--database-url", url, "--output", str(bak))
    assert res.returncode == 0, res.stderr
    # Overwrite without --force fails cleanly.
    res = _cli("backup", "--database-url", url, "--output", str(bak))
    assert res.returncode != 0
    res = _cli("verify", "--backup", str(bak))
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["verified"] is True
    target = tmp_path / "live.db"
    _make_db(target, 1, schema=HEAD)
    res = _cli("restore", "--backup", str(bak),
               "--database-url", f"sqlite:///{target}")
    assert res.returncode != 0  # no --yes
    assert _rows(target) == 1
    res = _cli("restore", "--backup", str(bak),
               "--database-url", f"sqlite:///{target}", "--yes")
    assert res.returncode == 0, res.stderr
    assert _rows(target) == 6
    res = _cli("prune", "--dir", str(bak.parent), "--keep", "1", "--dry-run")
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["dry_run"] is True
    assert bak.exists()


def test_cli_unsupported_url_does_not_echo_password(tmp_path):
    res = _cli("backup", "--database-url",
               f"mysql://user:{SENTINEL_PASS}@127.0.0.1:1/db",
               "--output", str(tmp_path / "o.db"))
    assert res.returncode != 0
    assert SENTINEL_PASS not in res.stdout + res.stderr
