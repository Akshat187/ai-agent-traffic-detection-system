"""Railway config-as-code, env template completeness, backup runner."""
import re
import sqlite3
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_railway_toml_declares_dockerfile_migration_and_readyz():
    cfg = tomllib.loads((ROOT / "railway.toml").read_text())
    assert cfg["build"]["builder"] == "DOCKERFILE"
    assert cfg["build"]["dockerfilePath"] == "docker/Dockerfile"
    assert (ROOT / cfg["build"]["dockerfilePath"]).exists()
    deploy = cfg["deploy"]
    assert deploy["preDeployCommand"] == ["alembic upgrade head"]
    assert deploy["healthcheckPath"] == "/readyz"
    assert deploy["restartPolicyType"] == "ON_FAILURE"
    # No secrets or variable values in config as code.
    text = (ROOT / "railway.toml").read_text()
    for token in ("DATABASE_URL=", "ADMIN_", "SECRET=", "PASSWORD", "TOKEN="):
        assert token not in text, token


def test_env_example_has_no_duplicate_keys_and_covers_platform_vars():
    keys = []
    for line in (ROOT / ".env.example").read_text().splitlines():
        m = re.match(r"([A-Z][A-Z0-9_]*)=", line)
        if m:
            keys.append(m.group(1))
    assert len(keys) == len(set(keys)), [k for k in keys if keys.count(k) > 1]
    text = (ROOT / ".env.example").read_text()
    for required in ("BACKUP_DIR=", "BACKUP_KEEP=", "RAILWAY_ENVIRONMENT",
                     "RAILWAY_ENVIRONMENT_NAME", "WS_DB_SPOOL_DIR=",
                     "MODEL_ARTIFACT_SHA256=", "PUBLIC_BASE_URL="):
        assert required in text, required


def test_dockerfile_ships_pg_client_for_in_container_backups():
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text()
    assert "postgresql-client" in dockerfile
    assert "USER appuser" in dockerfile


def test_backup_schedule_creates_verifies_and_prunes(tmp_path, monkeypatch):
    from scripts.backup_schedule import run_backup_schedule

    src = tmp_path / "src.db"
    conn = sqlite3.connect(src)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
    conn.execute("INSERT INTO t VALUES (1)")
    conn.commit(); conn.close()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{src}")
    backups = tmp_path / "backups"
    result = run_backup_schedule(backups, keep=2)
    assert Path(result["backup"]).exists()
    assert result["verified"]["sha256"] == result["created"]["sha256"]
    assert result["pruned"] == []


def test_backup_schedule_refuses_without_backup_dir(monkeypatch):
    from scripts.backup_schedule import main

    monkeypatch.delenv("BACKUP_DIR", raising=False)
    assert main([]) == 2
