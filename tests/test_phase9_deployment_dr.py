"""Phase 9: deployment config validation + backup/DR guards."""
import sqlite3
from pathlib import Path

import pytest

from apps.api.config import validate_deployment_config
from scripts.db_ops import backup_database, prune_backups, restore_database, verify_backup

ROOT = Path(__file__).resolve().parent.parent

GOOD_PROD = {
    "ENVIRONMENT": "production",
    "DEBUG": "false",
    "DATABASE_URL": "postgresql://u:p@db:5432/sentinel",
    "ADMIN_PASSWORD_HASH": "pbkdf2_sha256$600000$aa$bb",
    "ADMIN_API_KEY": "k" * 40,
    "ADMIN_SESSION_SECRET": "s" * 48,
    "COOKIE_SECURE": "true",
    "PUBLIC_BASE_URL": "https://detect.example.com",
    "CORS_ORIGINS": "https://detect.example.com",
    "EXTENSION_ALLOWED_ORIGINS": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
    "ENABLE_DEMO_SEED": "false",
    "DEMO_MODE": "false",
}


def test_good_production_config_passes_without_echoing_secrets():
    result = validate_deployment_config(dict(GOOD_PROD))
    assert result["ok"] is True, result
    assert result["production"] is True
    assert "s" * 48 not in str(result)


def test_production_config_rejects_unsafe_defaults():
    env = dict(GOOD_PROD, DEBUG="true", COOKIE_SECURE="false",
               EXTENSION_ALLOWED_ORIGINS="chrome-extension://*",
               ADMIN_SESSION_SECRET="change-me", ENABLE_DEMO_SEED="true",
               PUBLIC_BASE_URL="http://detect.example.com",
               CORS_ORIGINS="*")
    result = validate_deployment_config(env)
    assert result["ok"] is False
    joined = " ".join(result["errors"])
    for token in ("DEBUG", "COOKIE_SECURE", "EXTENSION_ALLOWED_ORIGINS",
                  "ADMIN_SESSION_SECRET", "ENABLE_DEMO_SEED", "PUBLIC_BASE_URL", "CORS_ORIGINS"):
        assert token in joined, token


def test_invalid_numeric_env_is_reported_not_crash():
    result = validate_deployment_config({"WEBHOOK_MAX_ATTEMPTS": "lots",
                                         "ADMIN_SESSION_TTL_SECONDS": "-5"})
    assert result["ok"] is False
    assert any("WEBHOOK_MAX_ATTEMPTS" in e for e in result["errors"])
    assert any("ADMIN_SESSION_TTL_SECONDS" in e for e in result["errors"])


def _make_db(path: Path, rows: int) -> str:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    conn.executemany("INSERT INTO t VALUES (?,?)", [(i, str(i)) for i in range(rows)])
    conn.commit(); conn.close()
    return f"sqlite:///{path}"


def test_backup_restore_roundtrip_and_same_path_guards(tmp_path):
    src = tmp_path / "src.db"; url = _make_db(src, 7)
    with pytest.raises(ValueError):
        backup_database(url, src)  # must not overwrite the live DB
    bak = tmp_path / "backups" / "b1.db"
    manifest = backup_database(url, bak)
    assert manifest["table_counts"] == {"t": 7}
    assert verify_backup(bak)["verified"] is True
    dst = tmp_path / "dst.db"; dst_url = _make_db(dst, 1)
    with pytest.raises(ValueError):
        restore_database(bak, f"sqlite:///{bak}")
    result = restore_database(bak, dst_url)
    assert result["table_counts"] == {"t": 7}
    conn = sqlite3.connect(dst)
    assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 7
    conn.close()


def test_prune_backups_keeps_newest(tmp_path):
    url = _make_db(tmp_path / "src.db", 2)
    import os, time
    for i in range(4):
        p = tmp_path / "backups" / f"b{i}.db"
        backup_database(url, p)
        os.utime(p, (1000 + i, 1000 + i))
    removed = prune_backups(tmp_path / "backups", keep=2)
    remaining = sorted(p.name for p in (tmp_path / "backups").glob("*.db"))
    assert remaining == ["b2.db", "b3.db"]
    assert len(removed) == 2
    assert not (tmp_path / "backups" / "b0.db.manifest.json").exists()


def test_docker_hygiene_and_env_example_coverage():
    ignore = (ROOT / ".dockerignore").read_text()
    for token in (".env", ".git", "backups", "*.db", ".venv"):
        assert token in ignore
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    assert "USER " in dockerfile and "root" not in dockerfile.split("USER ")[1].splitlines()[0]
    assert "PORT" in dockerfile  # Railway-style injected port honoured
    env_example = (ROOT / ".env.example").read_text()
    for var in ("ENVIRONMENT", "ADMIN_EMAIL", "MODEL_PATH", "THRESHOLDS_PATH",
                "INGEST_MAX_CHUNKS_PER_SESSION", "ALLOW_ANONYMOUS_INGEST"):
        assert var in env_example, var
    assert "chrome-extension://*" not in env_example
