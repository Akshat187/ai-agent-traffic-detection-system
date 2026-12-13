"""Portable helpers for tests that spawn real Uvicorn subprocesses.

Windows notes: ``Popen.terminate()``/``kill()`` map to TerminateProcess, and
file handles (SQLite DB, model file, spool) stay locked until the process
has actually exited, so cleanup must ``wait()`` after ``kill()`` too, not
just after ``terminate()``. Proxy environment variables are also stripped
for child servers: inherited ``ALL_PROXY``/``NO_PROXY`` values containing
bracketed IPv6 entries break httpx proxy parsing inside the child.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any, Dict, Optional

_PROXY_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


def subprocess_env_without_proxies(
    base: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Copy of the environment with proxy vars removed for loopback servers."""
    env = dict(os.environ if base is None else base)
    for key in _PROXY_KEYS:
        env.pop(key, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    return env


def popen_group_kwargs() -> Dict[str, Any]:
    """Start the child in its own process group/session where supported."""
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def stop_subprocess(proc: Optional[subprocess.Popen], timeout: float = 5.0) -> None:
    """Terminate a child and always reap it, including after kill()."""
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=timeout)
        return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=timeout)
    except Exception:
        pass
