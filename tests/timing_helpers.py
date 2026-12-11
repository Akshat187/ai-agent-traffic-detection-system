"""Shared helpers for timing-sensitive integration tests.

These helpers make tests wait for *conditions* instead of assuming a
particular interleaving of concurrent frames/processes. They never
swallow unexpected results: an ack wait fails on any frame that is not
the expected ``ack_ok`` or a legitimate at-least-once retry of an
already-delivered event the caller explicitly names.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

PROXY_ENV_VARS = (
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
)


def receive_ack_ok(
    ws: Any,
    *,
    retry_event_ids: Iterable[str] = (),
    max_frames: int = 50,
) -> Dict[str, Any]:
    """Return the next ``ack_ok`` frame from a TestClient WebSocket.

    The server's ack-retry timer may legitimately redeliver an
    unacked ``session_event`` (at-least-once delivery) before the
    ``ack_ok`` for a just-sent ack arrives, especially on slow CI
    runners. Such retries are drained only when their ``event_id``
    is in ``retry_event_ids``; any other frame is a hard failure so
    unexpected deliveries are never hidden.
    """
    allowed_retries = set(retry_event_ids)
    drained: List[str] = []
    for _ in range(max_frames):
        frame = ws.receive_json()
        frame_type = frame.get("type")
        if frame_type == "ack_ok":
            return frame
        if frame_type == "session_event" and frame.get("event_id") in allowed_retries:
            drained.append(str(frame.get("event_id")))
            continue
        raise AssertionError(
            f"Expected ack_ok (drained retries: {drained}), got frame: {frame!r}"
        )
    raise AssertionError(
        f"No ack_ok within {max_frames} frames (drained retries: {drained})"
    )


async def async_wait_until(
    predicate: Callable[[], bool],
    *,
    timeout: float = 10.0,
    interval: float = 0.05,
    description: str = "condition",
) -> None:
    """Poll ``predicate`` until true or raise with a clear message."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(interval)
    if predicate():
        return
    raise AssertionError(f"Timed out after {timeout:.1f}s waiting for: {description}")


def clean_child_env(env: Dict[str, str]) -> Dict[str, str]:
    """Copy ``env`` without proxy variables.

    Subprocess test servers are loopback-only; inheriting proxy
    settings (including malformed NO_PROXY values that httpx cannot
    parse) makes readiness probes fail for reasons unrelated to the
    server under test.
    """
    cleaned = dict(env)
    for key in PROXY_ENV_VARS:
        cleaned.pop(key, None)
    cleaned["NO_PROXY"] = "127.0.0.1,localhost"
    cleaned["no_proxy"] = "127.0.0.1,localhost"
    return cleaned


def start_logged_process(
    cmd: Sequence[str],
    *,
    cwd: str,
    env: Dict[str, str],
    log_path: Path,
) -> subprocess.Popen:
    """Start a subprocess with combined output captured to ``log_path``."""
    log_file = open(log_path, "wb")
    try:
        return subprocess.Popen(
            list(cmd),
            cwd=cwd,
            env=clean_child_env(env),
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
    finally:
        log_file.close()


def _log_tail(log_path: Optional[Path], max_chars: int = 4000) -> str:
    if log_path is None:
        return "<no log captured>"
    try:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"<could not read {log_path}: {exc}>"
    return text[-max_chars:] if text else "<log empty>"


def wait_for_servers_ready(
    hc: Any,
    targets: Sequence[Tuple[str, Optional[subprocess.Popen], Optional[Path]]],
    *,
    timeout: float = 90.0,
    interval: float = 0.25,
) -> None:
    """Wait until every ``(base_url, proc, log_path)`` serves /healthz 200.

    Fails fast if a process exits early, and includes each server's
    log tail in the failure message so CI failures are diagnosable
    instead of a bare "did not become healthy".
    """
    deadline = time.monotonic() + timeout
    ready = {url: False for url, _proc, _log in targets}
    last_errors: Dict[str, str] = {}
    while time.monotonic() < deadline:
        for url, proc, log_path in targets:
            if ready[url]:
                continue
            if proc is not None and proc.poll() is not None:
                raise AssertionError(
                    f"Server at {url} exited early with code {proc.returncode}.\n"
                    f"Log tail:\n{_log_tail(log_path)}"
                )
            try:
                response = hc.get(f"{url}/healthz")
                if response.status_code == 200:
                    ready[url] = True
                else:
                    last_errors[url] = f"HTTP {response.status_code}"
            except Exception as exc:  # connection refused while booting, etc.
                last_errors[url] = f"{type(exc).__name__}: {exc}"
        if all(ready.values()):
            return
        time.sleep(interval)
    details = "\n".join(
        f"{url}: ready={ready[url]} last_error={last_errors.get(url, 'none')}\n"
        f"Log tail:\n{_log_tail(log_path)}"
        for url, _proc, log_path in targets
    )
    raise AssertionError(
        f"Servers did not become healthy within {timeout:.0f}s.\n{details}"
    )


def receive_session_events(
    ws: Any,
    expected_event_ids: Sequence[str],
    *,
    max_extra_frames: int = 50,
) -> List[Dict[str, Any]]:
    """Collect ``session_event`` frames in exact expected order.

    At-least-once ack retries may redeliver an event already
    collected in this call before the next expected event arrives;
    those duplicates are skipped. Any other frame, or an event that
    is not the next expected one, is a hard failure.
    """
    collected: List[Dict[str, Any]] = []
    seen = set()
    extra = 0
    while len(collected) < len(expected_event_ids):
        frame = ws.receive_json()
        if frame.get("type") != "session_event":
            raise AssertionError(
                f"Expected session_event {expected_event_ids[len(collected)]!r}, "
                f"got frame: {frame!r}"
            )
        event_id = frame.get("event_id")
        if event_id in seen:
            extra += 1
            if extra > max_extra_frames:
                raise AssertionError(
                    f"More than {max_extra_frames} retry duplicates while "
                    f"collecting {list(expected_event_ids)!r}"
                )
            continue
        expected = expected_event_ids[len(collected)]
        if event_id != expected:
            raise AssertionError(
                f"Expected session_event {expected!r} in order, got {event_id!r} "
                f"(collected so far: {[f['event_id'] for f in collected]!r})"
            )
        seen.add(event_id)
        collected.append(frame)
    return collected


def receive_distinct_session_events(
    ws: Any,
    count: int,
    *,
    max_extra_frames: int = 200,
) -> List[Dict[str, Any]]:
    """Collect ``count`` distinct ``session_event`` frames.

    Duplicate redeliveries of already-collected events (ack retries)
    are skipped; non-session_event frames are a hard failure.
    """
    collected: List[Dict[str, Any]] = []
    seen = set()
    extra = 0
    while len(collected) < count:
        frame = ws.receive_json()
        if frame.get("type") != "session_event":
            raise AssertionError(
                f"Expected session_event ({len(collected)}/{count} collected), "
                f"got frame: {frame!r}"
            )
        event_id = frame.get("event_id")
        if event_id in seen:
            extra += 1
            if extra > max_extra_frames:
                raise AssertionError(
                    f"More than {max_extra_frames} retry duplicates while "
                    f"collecting {count} distinct session events"
                )
            continue
        seen.add(event_id)
        collected.append(frame)
    return collected
