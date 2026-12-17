"""Spool volume ownership: root entrypoint chowns narrow dirs, drops to appuser.

Regression for /readyz "spool degraded" on Railway: the /data volume mounts
as root, the image runs as non-root appuser, so WS_DB_SPOOL_DIR on the volume
was unwritable and the WAL spool fell back to ephemeral temp storage.
"""
import os
import pwd
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENTRYPOINT = ROOT / "scripts" / "docker_entrypoint.sh"


def test_dockerfile_wires_entrypoint_and_keeps_nonroot_user():
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text()
    assert "USER appuser" in dockerfile
    assert 'ENTRYPOINT ["sh", "scripts/docker_entrypoint.sh"]' in dockerfile
    # setpriv (privilege drop) must be present in the image.
    assert "util-linux" in dockerfile


def test_entrypoint_script_is_valid_shell_and_narrow():
    subprocess.run(["sh", "-n", str(ENTRYPOINT)], check=True)
    text = ENTRYPOINT.read_text()
    # Only the configured spool/backup dirs are claimed, never the volume
    # root or the whole filesystem, and root is dropped before exec.
    assert "WS_DB_SPOOL_DIR" in text and "BACKUP_DIR" in text
    assert "chown -R /" not in text
    assert "setpriv" in text and "--clear-groups" in text


@pytest.mark.skipif(os.geteuid() != 0, reason="root bootstrap path needs root")
def test_root_entrypoint_chowns_spool_and_drops_privileges(tmp_path):
    spool = tmp_path / "volume" / "ws-spool"
    spool.mkdir(parents=True)
    (spool / "ws_spool_worker.jsonl").write_text("{}\n")
    env = {
        **os.environ,
        "WS_DB_SPOOL_DIR": str(spool),
        "BACKUP_DIR": "",
        # appuser does not exist outside the image; nobody proves the drop.
        "SENTINELTRACE_APP_USER": "nobody",
    }
    out = subprocess.run(
        ["sh", str(ENTRYPOINT), "id", "-u"],
        env=env, capture_output=True, text=True, check=True,
    )
    assert int(out.stdout.strip()) == pwd.getpwnam("nobody").pw_uid
    assert spool.stat().st_uid == pwd.getpwnam("nobody").pw_uid
    assert (spool / "ws_spool_worker.jsonl").stat().st_uid == pwd.getpwnam("nobody").pw_uid


@pytest.mark.skipif(os.geteuid() != 0, reason="root bootstrap path needs root")
def test_root_entrypoint_refuses_shallow_paths():
    env = {
        **os.environ,
        "WS_DB_SPOOL_DIR": "/etc",
        "BACKUP_DIR": "relative/path",
        "SENTINELTRACE_APP_USER": "nobody",
    }
    out = subprocess.run(
        ["sh", str(ENTRYPOINT), "id", "-u"],
        env=env, capture_output=True, text=True, check=True,
    )
    assert int(out.stdout.strip()) == pwd.getpwnam("nobody").pw_uid
    assert "refusing to chown unsafe path: /etc" in out.stderr
    assert Path("/etc").stat().st_uid == 0
