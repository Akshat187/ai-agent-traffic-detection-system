"""PR18: Docker smoke (CI), drill guards, provenance repair, spool/lock portability."""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_docker_build_and_smoke():
    # Required in CI (or explicitly): a missing CLI/daemon must fail,
    # never silently skip the only Docker build verification.
    required = (os.getenv("REQUIRE_DOCKER") == "1"
                or os.getenv("GITHUB_ACTIONS") == "true")
    if not shutil.which("docker"):
        if required:
            pytest.fail("Docker required (CI/REQUIRE_DOCKER=1) but CLI missing")
        pytest.skip("docker CLI not available in this environment")
    try:
        daemon = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        daemon = None
        daemon_error = str(exc)
    else:
        daemon_error = (daemon.stderr or daemon.stdout).strip()
    if daemon is None or daemon.returncode != 0:
        if required:
            pytest.fail(f"Docker required but daemon unavailable: {daemon_error}")
        pytest.skip(f"docker daemon not available: {daemon_error}")
    tag = "sentineltrace-pr18-smoke"
    build = subprocess.run(
        ["docker", "build", "-f", "docker/Dockerfile", "-t", tag, "."],
        cwd=ROOT, capture_output=True, text=True, timeout=1200)
    assert build.returncode == 0, build.stdout[-3000:] + build.stderr[-3000:]
    run = subprocess.run(
        ["docker", "run", "-d", "--rm", "-p", "127.0.0.1::8000",
         "-e", "ENVIRONMENT=development",
         "-e", "SENTINELTRACE_ALLOW_NONPRODUCTION_STARTUP=true",
         "-e", "DATABASE_URL=sqlite:////app/data/smoke.db",
         "-e", "WS_DB_SPOOL_DIR=/app/.sentineltrace_spool", tag],
        capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    container = run.stdout.strip()
    try:
        port = subprocess.run(["docker", "port", container, "8000"],
                              capture_output=True, text=True,
                              timeout=30).stdout.strip().rsplit(":", 1)[-1]
        deadline = time.time() + 90
        last = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/healthz", timeout=4) as resp:
                    assert resp.status == 200
                    return
            except Exception as exc:  # container still starting
                last = exc
                time.sleep(2)
        logs = subprocess.run(["docker", "logs", container],
                              capture_output=True, text=True, timeout=30)
        pytest.fail(f"healthz never passed: {last}\n{logs.stdout[-2000:]}"
                    f"{logs.stderr[-2000:]}")
    finally:
        subprocess.run(["docker", "stop", container],
                       capture_output=True, timeout=60)


def test_drill_refuses_non_test_database():
    env = {**os.environ,
           "DRILL_DATABASE_URL": "postgresql://u:p@h/production",
           "DRILL_RESTORE_URL": "postgresql://u:p@h/production2"}
    result = subprocess.run(
        [sys.executable, "scripts/verify_deployment_drill.py"], cwd=ROOT,
        env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert "Refusing" in (result.stdout + result.stderr)


def test_provenance_repair_dry_run_and_apply(tmp_path):
    from scripts.repair_dataset_provenance import repair_split
    split = tmp_path / "benchmarks"
    split.mkdir()
    legacy = {"ground_truth_label": "HUMAN", "is_synthetic": False,
              "data_source": "benchmark_organic_mouse"}
    real = {"ground_truth_label": "TRADITIONAL_AUTOMATION", "is_synthetic": False,
            "data_source": "real_capture", "subtype": "playwright"}
    (split / "a.json").write_text(json.dumps(legacy))
    (split / "b.json").write_text(json.dumps(real))
    report = repair_split(split, apply=False)
    assert report["would_change"] == 1
    assert json.loads((split / "a.json").read_text())["is_synthetic"] is False
    repair_split(split, apply=True)
    fixed = json.loads((split / "a.json").read_text())
    assert fixed["is_synthetic"] is True
    assert fixed["subtype"] == "organic_mouse"
    assert json.loads((split / "b.json").read_text()) == real


def test_spool_temp_roots_not_persistent_on_any_os():
    from apps.api.routes.ws import _is_persistent_spool_path
    assert _is_persistent_spool_path("/tmp") is False
    assert _is_persistent_spool_path("/var/tmp") is False
    assert _is_persistent_spool_path("/dev/shm") is False
    assert _is_persistent_spool_path("/data/spool") is True


def test_backup_schedule_imports_without_fcntl():
    # Import must succeed on Windows too (lock falls back to msvcrt).
    import scripts.backup_schedule as schedule
    assert callable(schedule._acquire_lock)
