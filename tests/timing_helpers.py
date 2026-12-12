"""Shared helpers for timing-sensitive integration tests.

These helpers make tests wait for *conditions* instead of assuming a
particular interleaving of concurrent frames/processes. They never
swallow unexpected results.

Duplicate ``session_event`` frames are drained/skipped only when they
are legitimate ack-retries: ``delivery_attempt >= 2``, strictly
increasing per event, matching the original frame's
site/cursor/session identity where that context is known, and within
the legitimate retry envelope (at most 4 retries per event -- the
server's default ``WS_MAX_RETRY_ATTEMPTS=5`` means attempts 2-5 --
and a bounded total). A fresh attempt-1 redelivery, or a missing /
invalid ``delivery_attempt``, is a hard failure even for allowlisted
or already-collected event ids: that is exactly the
redelivery-after-ACK bug class these tests exist to catch.

Every receive is bounded by an overall deadline (see
``_receive_frame``), so a lost frame fails with diagnostics instead
of hanging to the CI job timeout.
"""

from __future__ import annotations

import asyncio
import math
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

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

# Legitimate ack-retry envelope: default max attempts is 5, so an
# event is redelivered at most 4 times (attempts 2, 3, 4, 5), each at
# least one ack-timeout apart. The total cap additionally bounds a
# retry sweep across many in-scope events (e.g. 240 unacked events
# whose retries were queued during a >10s client stall) without
# absorbing an unbounded duplicate flood.
MAX_RETRIES_PER_EVENT = 4
_MAX_TOTAL_RETRIES = 50
# The server caps configured max attempts at 20
# (``_resolve_max_retries``), so no legitimate frame exceeds this.
_MAX_DELIVERY_ATTEMPT = 20
_IDENTITY_FIELDS = ("site_id", "cursor", "session_id")
_ACK_ID_LIST_FIELDS = ("acked", "duplicate", "ignored", "rejected")


def _short(value: Any, limit: int = 600) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "...<truncated>"


def _validate_timeout(timeout: float) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError(f"timeout must be a positive finite number, got {timeout!r}")
    return float(timeout)


def _validate_caps(
    max_retries_per_event: int,
    max_total_retries: Optional[int],
    *,
    scope_count: int,
) -> Tuple[int, int]:
    """Validate duplicate caps; callers may only tighten, never loosen."""
    if (
        isinstance(max_retries_per_event, bool)
        or not isinstance(max_retries_per_event, int)
        or not 0 <= max_retries_per_event <= MAX_RETRIES_PER_EVENT
    ):
        raise ValueError(
            f"max_retries_per_event must be an int in "
            f"[0, {MAX_RETRIES_PER_EVENT}], got {max_retries_per_event!r}"
        )
    ceiling = min(_MAX_TOTAL_RETRIES, max_retries_per_event * scope_count)
    if max_total_retries is None:
        return max_retries_per_event, ceiling
    if (
        isinstance(max_total_retries, bool)
        or not isinstance(max_total_retries, int)
        or not 0 <= max_total_retries <= ceiling
    ):
        raise ValueError(
            f"max_total_retries must be an int in [0, {ceiling}] for "
            f"{scope_count} in-scope event(s), got {max_total_retries!r}"
        )
    return max_retries_per_event, max_total_retries


def _validate_expected_site_id(expected_site_id: Optional[str]) -> Optional[str]:
    if expected_site_id is not None and (
        not isinstance(expected_site_id, str) or not expected_site_id
    ):
        raise ValueError(
            f"expected_site_id must be a non-empty string or None, "
            f"got {expected_site_id!r}"
        )
    return expected_site_id


def _identity_value_ok(field: str, value: Any) -> bool:
    if field == "cursor":
        return (
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
        )
    return isinstance(value, str) and bool(value)


def _context_map(
    frames: Iterable[Mapping[str, Any]],
    *,
    label: str,
    expected_site_id: Optional[str],
) -> Dict[str, Dict[str, Any]]:
    """Index caller-supplied original/expected frames by event_id.

    Each entry must carry ``event_id`` and may carry any of
    site_id/cursor/session_id/delivery_attempt. Supplied identity
    fields are asserted against received frames; conflicting entries
    for the same event are a caller error.
    """
    context: Dict[str, Dict[str, Any]] = {}
    for frame in frames:
        if not isinstance(frame, Mapping):
            raise ValueError(f"{label} entries must be mappings, got {_short(frame)}")
        event_id = frame.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError(
                f"{label} entry needs a non-empty string event_id, "
                f"got {_short(frame)}"
            )
        entry: Dict[str, Any] = {}
        for field in _IDENTITY_FIELDS:
            if field in frame:
                if not _identity_value_ok(field, frame[field]):
                    raise ValueError(
                        f"{label} entry for {event_id!r} has invalid "
                        f"{field}: {frame[field]!r}"
                    )
                entry[field] = frame[field]
        if "delivery_attempt" in frame:
            attempt = frame["delivery_attempt"]
            if (
                isinstance(attempt, bool)
                or not isinstance(attempt, int)
                or not 1 <= attempt <= _MAX_DELIVERY_ATTEMPT
            ):
                raise ValueError(
                    f"{label} entry for {event_id!r} has invalid "
                    f"delivery_attempt: {attempt!r}"
                )
            entry["delivery_attempt"] = attempt
        if (
            expected_site_id is not None
            and "site_id" in entry
            and entry["site_id"] != expected_site_id
        ):
            raise ValueError(
                f"{label} entry for {event_id!r} has site_id "
                f"{entry['site_id']!r}, conflicting with "
                f"expected_site_id {expected_site_id!r}"
            )
        existing = context.get(event_id)
        if existing is None:
            context[event_id] = entry
        else:
            for field, value in entry.items():
                if field in existing and existing[field] != value:
                    raise ValueError(
                        f"conflicting {label} entries for {event_id!r}: "
                        f"{field} {existing[field]!r} != {value!r}"
                    )
                existing[field] = value
    return context


def _receive_frame(
    ws: Any,
    *,
    deadline: float,
    timeout: float,
    description: str,
    progress: Callable[[], str],
) -> Dict[str, Any]:
    """Receive one frame, bounded by the caller's overall deadline.

    TestClient's ``receive_json()`` blocks with no timeout, so the
    receive runs on a daemon thread joined for the remaining time.
    On success the thread has finished and exactly one frame was
    consumed. On timeout the thread cannot be killed and may still
    consume a late frame, so the socket is poisoned: the failure
    message says so and the test must not reuse the socket (it has
    already failed). No frame is ever silently swallowed on the
    success path.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AssertionError(
            f"Timed out after {timeout:.3g}s waiting for {description} "
            f"({progress()}); deadline already exceeded before receive"
        )
    result: Dict[str, Any] = {}

    def _run() -> None:
        try:
            result["frame"] = ws.receive_json()
        except BaseException as exc:  # propagated below with context
            result["error"] = exc

    thread = threading.Thread(
        target=_run, name="timing-helpers-receive", daemon=True
    )
    thread.start()
    thread.join(remaining)
    if thread.is_alive():
        raise AssertionError(
            f"Timed out after {timeout:.3g}s waiting for {description} "
            f"({progress()}); the abandoned receiver thread may still "
            f"consume a late frame, so this socket is poisoned and "
            f"must not be reused"
        )
    if "error" in result:
        raise AssertionError(
            f"Receive failed while waiting for {description} "
            f"({progress()}): {type(result['error']).__name__}: "
            f"{result['error']}"
        ) from result["error"]
    frame = result.get("frame")
    if not isinstance(frame, dict):
        raise AssertionError(
            f"Malformed non-object frame while waiting for "
            f"{description} ({progress()}): {_short(frame)}"
        )
    return frame


def _validate_session_frame(
    frame: Dict[str, Any],
    *,
    expected_site_id: Optional[str],
    context: Optional[Mapping[str, Any]],
    description: str,
) -> Tuple[str, int]:
    """Validate a session_event frame's identity; return (id, attempt)."""
    event_id = frame.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise AssertionError(
            f"{description}: session_event with missing/invalid "
            f"event_id: {_short(frame)}"
        )
    attempt = frame.get("delivery_attempt")
    if (
        isinstance(attempt, bool)
        or not isinstance(attempt, int)
        or not 1 <= attempt <= _MAX_DELIVERY_ATTEMPT
    ):
        raise AssertionError(
            f"{description}: session_event {event_id!r} has "
            f"missing/invalid delivery_attempt {attempt!r} "
            f"(must be an int in [1, {_MAX_DELIVERY_ATTEMPT}]); "
            f"frame: {_short(frame)}"
        )
    for field in _IDENTITY_FIELDS:
        if field in frame and not _identity_value_ok(field, frame[field]):
            raise AssertionError(
                f"{description}: session_event {event_id!r} has "
                f"invalid {field} {frame[field]!r}; frame: {_short(frame)}"
            )
    if expected_site_id is not None and frame.get("site_id") != expected_site_id:
        raise AssertionError(
            f"{description}: session_event {event_id!r} has site_id "
            f"{frame.get('site_id')!r}, expected {expected_site_id!r}; "
            f"frame: {_short(frame)}"
        )
    if context:
        for field in _IDENTITY_FIELDS:
            if field in context and frame.get(field) != context[field]:
                raise AssertionError(
                    f"{description}: session_event {event_id!r} has "
                    f"{field} {frame.get(field)!r}, expected "
                    f"{context[field]!r}; frame: {_short(frame)}"
                )
    return event_id, attempt


def _check_retry_duplicate(
    frame: Dict[str, Any],
    event_id: str,
    attempt: int,
    *,
    original_identity: Optional[Mapping[str, Any]],
    last_attempt: Optional[int],
    counts: Dict[str, int],
    total: int,
    max_retries_per_event: int,
    max_total_retries: int,
    description: str,
) -> int:
    """Assert a duplicate is a legitimate ack-retry; return new total.

    ``original_identity``, when given, is the original frame's exact
    identity: a retry is a copy of the original wire frame, so its
    site/cursor/session presence and values must match exactly.
    """
    if attempt < 2:
        raise AssertionError(
            f"{description}: fresh attempt-1 redelivery of "
            f"{event_id!r} is not an ack-retry and is never drained/"
            f"skipped, even when allowlisted/already collected; "
            f"frame: {_short(frame)}"
        )
    if last_attempt is not None and attempt <= last_attempt:
        raise AssertionError(
            f"{description}: duplicate of {event_id!r} has "
            f"delivery_attempt {attempt}, not greater than the "
            f"previously seen attempt {last_attempt}; a legitimate "
            f"ack-retry increments the attempt; frame: {_short(frame)}"
        )
    if original_identity is not None:
        for field in _IDENTITY_FIELDS:
            in_original = field in original_identity
            if in_original != (field in frame) or (
                in_original and frame[field] != original_identity[field]
            ):
                raise AssertionError(
                    f"{description}: retry of {event_id!r} has "
                    f"{field} {frame.get(field)!r}, original had "
                    f"{original_identity.get(field)!r}; "
                    f"frame: {_short(frame)}"
                )
    counts[event_id] = counts.get(event_id, 0) + 1
    if counts[event_id] > max_retries_per_event:
        raise AssertionError(
            f"{description}: more than {max_retries_per_event} "
            f"retries of {event_id!r} (legitimate envelope is at "
            f"most {MAX_RETRIES_PER_EVENT} per event); "
            f"counts: {counts!r}; frame: {_short(frame)}"
        )
    total += 1
    if total > max_total_retries:
        raise AssertionError(
            f"{description}: more than {max_total_retries} total "
            f"retry duplicates (legitimate envelope is at most "
            f"{MAX_RETRIES_PER_EVENT} per event, {_MAX_TOTAL_RETRIES} "
            f"total); counts: {counts!r}; frame: {_short(frame)}"
        )
    return total


def _validate_ack_ok(frame: Dict[str, Any], description: str) -> None:
    cursor = frame.get("cursor")
    if (
        isinstance(cursor, bool)
        or not isinstance(cursor, int)
        or cursor < 0
    ):
        raise AssertionError(
            f"{description}: malformed ack_ok with missing/invalid "
            f"cursor {cursor!r}; frame: {_short(frame)}"
        )
    for field in _ACK_ID_LIST_FIELDS:
        value = frame.get(field)
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            raise AssertionError(
                f"{description}: malformed ack_ok with missing/invalid "
                f"{field} {value!r}; frame: {_short(frame)}"
            )


def receive_ack_ok(
    ws: Any,
    *,
    retry_event_ids: Iterable[str] = (),
    retry_frames: Iterable[Mapping[str, Any]] = (),
    expected_site_id: Optional[str] = None,
    timeout: float = 20.0,
    max_retries_per_event: int = MAX_RETRIES_PER_EVENT,
    max_total_retries: Optional[int] = None,
) -> Dict[str, Any]:
    """Return the next ``ack_ok`` frame from a TestClient WebSocket.

    The server's ack-retry timer may legitimately redeliver an
    unacked ``session_event`` before the ``ack_ok`` for a just-sent
    ack arrives, especially on slow CI runners. Such a frame is
    drained only when it is a genuine ack-retry of an event the
    caller names (``retry_event_ids`` and/or the originally received
    ``retry_frames``, whose site/cursor/session identity the retry
    must match exactly): ``delivery_attempt >= 2``, strictly
    increasing per event, within the retry envelope. A fresh
    attempt-1 (or missing/invalid-attempt) redelivery of an
    allowlisted id, any other event, and any other frame type are
    hard failures. The whole wait is bounded by ``timeout`` seconds.
    """
    timeout = _validate_timeout(timeout)
    expected_site_id = _validate_expected_site_id(expected_site_id)
    allowed: Set[str] = set()
    for event_id in retry_event_ids:
        if not isinstance(event_id, str) or not event_id:
            raise ValueError(
                f"retry_event_ids must be non-empty strings, got {event_id!r}"
            )
        allowed.add(event_id)
    context = _context_map(
        retry_frames, label="retry_frames", expected_site_id=expected_site_id
    )
    allowed.update(context)
    per_event_cap, total_cap = _validate_caps(
        max_retries_per_event, max_total_retries, scope_count=len(allowed)
    )
    description = "ack_ok"
    drained: List[Tuple[str, int]] = []
    counts: Dict[str, int] = {}
    last_attempt: Dict[str, Optional[int]] = {
        event_id: context.get(event_id, {}).get("delivery_attempt")
        for event_id in allowed
    }
    total = 0
    deadline = time.monotonic() + timeout
    while True:
        frame = _receive_frame(
            ws,
            deadline=deadline,
            timeout=timeout,
            description=description,
            progress=lambda: f"drained retries: {drained!r}",
        )
        frame_type = frame.get("type")
        if frame_type == "ack_ok":
            _validate_ack_ok(frame, description)
            return frame
        if frame_type != "session_event":
            raise AssertionError(
                f"Expected ack_ok (drained retries: {drained!r}), "
                f"got frame: {_short(frame)}"
            )
        peeked_id = frame.get("event_id")
        event_id, attempt = _validate_session_frame(
            frame,
            expected_site_id=expected_site_id,
            context=context.get(peeked_id) if isinstance(peeked_id, str) else None,
            description=description,
        )
        if event_id not in allowed:
            raise AssertionError(
                f"Expected ack_ok (drained retries: {drained!r}), "
                f"got unexpected session_event {event_id!r}: "
                f"{_short(frame)}"
            )
        total = _check_retry_duplicate(
            frame,
            event_id,
            attempt,
            original_identity=context.get(event_id),
            last_attempt=last_attempt.get(event_id),
            counts=counts,
            total=total,
            max_retries_per_event=per_event_cap,
            max_total_retries=total_cap,
            description=description,
        )
        last_attempt[event_id] = attempt
        drained.append((event_id, attempt))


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


def _collect_session_events(
    ws: Any,
    *,
    count: int,
    expected_order: Optional[List[str]],
    expected_ids: Optional[Set[str]],
    expected_site_id: Optional[str],
    context: Dict[str, Dict[str, Any]],
    timeout: float,
    max_retries_per_event: int,
    max_total_retries: Optional[int],
    description: str,
) -> List[Dict[str, Any]]:
    per_event_cap, total_cap = _validate_caps(
        max_retries_per_event, max_total_retries, scope_count=count
    )
    collected: List[Dict[str, Any]] = []
    collected_identity: Dict[str, Dict[str, Any]] = {}
    last_attempt: Dict[str, int] = {}
    counts: Dict[str, int] = {}
    skipped: List[Tuple[str, int]] = []
    total = 0
    deadline = time.monotonic() + timeout

    def _progress() -> str:
        return (
            f"collected: {[f['event_id'] for f in collected]!r}, "
            f"skipped retries: {skipped!r}"
        )

    while len(collected) < count:
        frame = _receive_frame(
            ws,
            deadline=deadline,
            timeout=timeout,
            description=description,
            progress=_progress,
        )
        if frame.get("type") != "session_event":
            raise AssertionError(
                f"Expected {description} ({_progress()}), "
                f"got frame: {_short(frame)}"
            )
        peeked_id = frame.get("event_id")
        if isinstance(peeked_id, str) and peeked_id in collected_identity:
            frame_context: Optional[Mapping[str, Any]] = collected_identity[
                peeked_id
            ]
        elif isinstance(peeked_id, str):
            frame_context = context.get(peeked_id)
        else:
            frame_context = None
        event_id, attempt = _validate_session_frame(
            frame,
            expected_site_id=expected_site_id,
            context=frame_context,
            description=description,
        )
        if event_id in collected_identity:
            total = _check_retry_duplicate(
                frame,
                event_id,
                attempt,
                original_identity=collected_identity[event_id],
                last_attempt=last_attempt[event_id],
                counts=counts,
                total=total,
                max_retries_per_event=per_event_cap,
                max_total_retries=total_cap,
                description=description,
            )
            last_attempt[event_id] = attempt
            skipped.append((event_id, attempt))
            continue
        if expected_order is not None:
            expected = expected_order[len(collected)]
            if event_id != expected:
                raise AssertionError(
                    f"Expected session_event {expected!r} in order, "
                    f"got {event_id!r} ({_progress()}); "
                    f"frame: {_short(frame)}"
                )
        elif expected_ids is not None and event_id not in expected_ids:
            remaining = sorted(expected_ids - set(collected_identity))
            raise AssertionError(
                f"Unexpected session_event {event_id!r} while "
                f"collecting {description}; still expected: "
                f"{remaining!r} ({_progress()}); frame: {_short(frame)}"
            )
        collected.append(frame)
        collected_identity[event_id] = {
            field: frame[field] for field in _IDENTITY_FIELDS if field in frame
        }
        last_attempt[event_id] = attempt
    return collected


def receive_session_events(
    ws: Any,
    expected_event_ids: Sequence[str],
    *,
    expected_site_id: Optional[str] = None,
    expected_frames: Iterable[Mapping[str, Any]] = (),
    timeout: float = 30.0,
    max_retries_per_event: int = MAX_RETRIES_PER_EVENT,
    max_total_retries: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Collect ``session_event`` frames in exact expected order.

    ``expected_frames`` optionally supplies known identity context
    (site/cursor/session per event_id, e.g. from REST rows or the
    payloads the test created); supplied fields are asserted on the
    received frames, as is ``expected_site_id``.

    A duplicate of an already-collected event is skipped only when
    it is a genuine ack-retry (``delivery_attempt >= 2``, strictly
    increasing, identity identical to the collected frame, within
    the retry envelope). A fresh attempt-1 or missing/invalid-
    attempt duplicate, any other frame type, and any out-of-order
    event are hard failures. The whole collect is bounded by
    ``timeout`` seconds.
    """
    timeout = _validate_timeout(timeout)
    expected_site_id = _validate_expected_site_id(expected_site_id)
    expected_order = list(expected_event_ids)
    if not expected_order:
        raise ValueError("expected_event_ids must be non-empty")
    for event_id in expected_order:
        if not isinstance(event_id, str) or not event_id:
            raise ValueError(
                f"expected_event_ids must be non-empty strings, "
                f"got {event_id!r}"
            )
    if len(set(expected_order)) != len(expected_order):
        raise ValueError(
            f"expected_event_ids contains duplicates: {expected_order!r}"
        )
    context = _context_map(
        expected_frames,
        label="expected_frames",
        expected_site_id=expected_site_id,
    )
    unknown = sorted(set(context) - set(expected_order))
    if unknown:
        raise ValueError(
            f"expected_frames contains ids not in expected_event_ids: "
            f"{unknown!r}"
        )
    return _collect_session_events(
        ws,
        count=len(expected_order),
        expected_order=expected_order,
        expected_ids=None,
        expected_site_id=expected_site_id,
        context=context,
        timeout=timeout,
        max_retries_per_event=max_retries_per_event,
        max_total_retries=max_total_retries,
        description=f"session_events {expected_order!r} in order",
    )


def receive_distinct_session_events(
    ws: Any,
    count: int,
    *,
    expected_event_ids: Optional[Iterable[str]] = None,
    expected_site_id: Optional[str] = None,
    expected_frames: Iterable[Mapping[str, Any]] = (),
    timeout: float = 30.0,
    max_retries_per_event: int = MAX_RETRIES_PER_EVENT,
    max_total_retries: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Collect ``count`` distinct ``session_event`` frames.

    When ``expected_event_ids`` is given (callers should give it
    whenever the identity set is determinable), it must contain
    exactly ``count`` ids and any other event is a hard failure
    immediately, rather than being collected and counted. Arrival
    order is not asserted here; callers that know it should use
    ``receive_session_events`` or assert order (e.g. strictly
    increasing cursors) on the returned frames.
    ``expected_frames``/``expected_site_id`` assert identity fields
    as in ``receive_session_events``.

    Duplicates of already-collected events are skipped only as
    genuine ack-retries (see ``receive_session_events``); fresh
    attempt-1 or missing/invalid-attempt duplicates and
    non-session_event frames are hard failures. The whole collect
    is bounded by ``timeout`` seconds.
    """
    timeout = _validate_timeout(timeout)
    expected_site_id = _validate_expected_site_id(expected_site_id)
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        raise ValueError(f"count must be a positive int, got {count!r}")
    expected_ids: Optional[Set[str]] = None
    if expected_event_ids is not None:
        expected_list = list(expected_event_ids)
        for event_id in expected_list:
            if not isinstance(event_id, str) or not event_id:
                raise ValueError(
                    f"expected_event_ids must be non-empty strings, "
                    f"got {event_id!r}"
                )
        if len(set(expected_list)) != len(expected_list):
            raise ValueError(
                f"expected_event_ids contains duplicates: "
                f"{expected_list!r}"
            )
        if len(expected_list) != count:
            raise ValueError(
                f"expected_event_ids has {len(expected_list)} ids "
                f"but count is {count}"
            )
        expected_ids = set(expected_list)
    context = _context_map(
        expected_frames,
        label="expected_frames",
        expected_site_id=expected_site_id,
    )
    if expected_ids is not None:
        unknown = sorted(set(context) - expected_ids)
        if unknown:
            raise ValueError(
                f"expected_frames contains ids not in "
                f"expected_event_ids: {unknown!r}"
            )
    return _collect_session_events(
        ws,
        count=count,
        expected_order=None,
        expected_ids=expected_ids,
        expected_site_id=expected_site_id,
        context=context,
        timeout=timeout,
        max_retries_per_event=max_retries_per_event,
        max_total_retries=max_total_retries,
        description=f"{count} distinct session_events",
    )
