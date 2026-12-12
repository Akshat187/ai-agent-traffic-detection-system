"""Unit tests for tests.timing_helpers (CI timing-flake hardening)."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from tests.timing_helpers import (
    async_wait_until,
    clean_child_env,
    receive_ack_ok,
    receive_distinct_session_events,
    receive_session_events,
)


class _FakeWS:
    def __init__(self, frames):
        self._frames = list(frames)

    def receive_json(self):
        return self._frames.pop(0)


class _BlockingWS:
    """receive_json blocks until released (like a wedged TestClient)."""

    def __init__(self, frames=()):
        self._frames = list(frames)
        self.release = threading.Event()

    def receive_json(self):
        if self._frames:
            return self._frames.pop(0)
        self.release.wait(timeout=10)
        return {"type": "ack_ok"}


def _ev(event_id, attempt=1, *, site_id="site_1", cursor=10, session_id="sess_1"):
    frame = {
        "type": "session_event",
        "event_id": event_id,
        "site_id": site_id,
        "cursor": cursor,
        "session_id": session_id,
    }
    if attempt != "missing":
        frame["delivery_attempt"] = attempt
    return frame


def _ack(cursor=7, acked=("ev_1",)):
    return {
        "type": "ack_ok",
        "acked": list(acked),
        "duplicate": [],
        "ignored": [],
        "rejected": [],
        "cursor": cursor,
    }


# --- receive_ack_ok -------------------------------------------------------


def test_receive_ack_ok_drains_named_retries_only():
    original = _ev("ev_1", 1)
    ws = _FakeWS([_ev("ev_1", 2), _ev("ev_1", 3), _ack()])
    frame = receive_ack_ok(
        ws, retry_frames=[original], expected_site_id="site_1"
    )
    assert frame["cursor"] == 7


def test_receive_ack_ok_rejects_fresh_attempt1_even_when_allowlisted():
    # The redelivery-after-ACK bug class: attempt-1 is never a retry.
    ws = _FakeWS([_ev("ev_1", 1), _ack()])
    with pytest.raises(AssertionError, match="fresh attempt-1"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"], retry_frames=[_ev("ev_1", 1)])


@pytest.mark.parametrize("attempt", ["missing", None, "2", 2.0, True, 0, 21])
def test_receive_ack_ok_rejects_missing_or_invalid_attempt(attempt):
    ws = _FakeWS([_ev("ev_1", attempt), _ack()])
    with pytest.raises(AssertionError, match="delivery_attempt"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


@pytest.mark.parametrize(
    "override",
    [
        {"site_id": "OTHER"},
        {"cursor": 999999},
        {"session_id": "other_sess"},
    ],
)
def test_receive_ack_ok_rejects_retry_with_wrong_identity(override):
    retry = _ev("ev_1", 2, **{**{"site_id": "site_1", "cursor": 10,
                                 "session_id": "sess_1"}, **override})
    ws = _FakeWS([retry, _ack()])
    with pytest.raises(AssertionError, match="expected|original had"):
        receive_ack_ok(
            ws, retry_frames=[_ev("ev_1", 1)], expected_site_id="site_1"
        )


def test_receive_ack_ok_rejects_retry_missing_identity_field():
    retry = _ev("ev_1", 2)
    del retry["cursor"]
    ws = _FakeWS([retry, _ack()])
    with pytest.raises(AssertionError, match="cursor"):
        receive_ack_ok(ws, retry_frames=[_ev("ev_1", 1)])


def test_receive_ack_ok_rejects_non_increasing_retry_attempt():
    ws = _FakeWS([_ev("ev_1", 2), _ev("ev_1", 2), _ack()])
    with pytest.raises(AssertionError, match="not greater"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


def test_receive_ack_ok_per_event_retry_cap():
    # Legit envelope: attempts 2-5 (4 retries); the 5th retry fails.
    ws = _FakeWS([_ev("ev_1", attempt) for attempt in (2, 3, 4, 5)] + [_ack()])
    assert receive_ack_ok(ws, retry_event_ids=["ev_1"])["cursor"] == 7
    ws = _FakeWS(
        [_ev("ev_1", attempt) for attempt in (2, 3, 4, 5, 6)] + [_ack()]
    )
    with pytest.raises(AssertionError, match="more than 4 retries"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


def test_receive_ack_ok_total_retry_cap():
    frames = [_ev("ev_1", 2), _ev("ev_2", 2), _ev("ev_1", 3), _ack()]
    ws = _FakeWS(frames)
    with pytest.raises(AssertionError, match="more than 2 total"):
        receive_ack_ok(
            ws, retry_event_ids=["ev_1", "ev_2"], max_total_retries=2
        )


def test_receive_ack_ok_rejects_unexpected_event():
    ws = _FakeWS([_ev("ev_other", 2)])
    with pytest.raises(AssertionError, match="unexpected session_event"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


def test_receive_ack_ok_rejects_unexpected_frame_type():
    ws = _FakeWS([{"type": "ws_status", "status": "degraded"}])
    with pytest.raises(AssertionError, match="Expected ack_ok"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


@pytest.mark.parametrize(
    "frame",
    [
        {"type": "ack_ok"},
        {**_ack(), "cursor": 999999.5},
        {**_ack(), "acked": "ev_1"},
        {k: v for k, v in _ack().items() if k != "rejected"},
    ],
)
def test_receive_ack_ok_rejects_malformed_ack(frame):
    with pytest.raises(AssertionError, match="malformed ack_ok"):
        receive_ack_ok(_FakeWS([frame]))


def test_receive_ack_ok_deadline_with_diagnostics():
    ws = _BlockingWS([_ev("ev_1", 2)])
    started = time.monotonic()
    with pytest.raises(AssertionError, match="poisoned") as excinfo:
        receive_ack_ok(ws, retry_event_ids=["ev_1"], timeout=0.3)
    assert time.monotonic() - started < 3
    assert "Timed out" in str(excinfo.value)
    assert "ev_1" in str(excinfo.value)  # drained retries in diagnostics
    ws.release.set()  # let the abandoned receiver thread finish
    time.sleep(0.05)


# --- receive_session_events -----------------------------------------------


def test_receive_session_events_skips_retry_duplicates_in_order():
    ws = _FakeWS(
        [
            _ev("ev_1", 1, cursor=10, session_id="s1"),
            _ev("ev_1", 2, cursor=10, session_id="s1"),  # ack retry
            _ev("ev_2", 1, cursor=11, session_id="s2"),
        ]
    )
    frames = receive_session_events(
        ws,
        ["ev_1", "ev_2"],
        expected_site_id="site_1",
        expected_frames=[
            {"event_id": "ev_1", "cursor": 10, "session_id": "s1"},
            {"event_id": "ev_2", "cursor": 11, "session_id": "s2"},
        ],
    )
    assert [f["event_id"] for f in frames] == ["ev_1", "ev_2"]


def test_receive_session_events_rejects_fresh_or_invalid_duplicate():
    for attempt in (1, "missing", "2"):
        ws = _FakeWS(
            [_ev("ev_1", 1), _ev("ev_1", attempt), _ev("ev_2", 1, cursor=11)]
        )
        with pytest.raises(AssertionError, match="attempt"):
            receive_session_events(ws, ["ev_1", "ev_2"])


def test_receive_session_events_rejects_duplicate_with_wrong_identity():
    ws = _FakeWS(
        [
            _ev("ev_1", 1, cursor=10),
            _ev("ev_1", 2, cursor=999999),
            _ev("ev_2", 1, cursor=11),
        ]
    )
    with pytest.raises(AssertionError, match="cursor"):
        receive_session_events(ws, ["ev_1", "ev_2"])


def test_receive_session_events_rejects_wrong_expected_identity():
    ws = _FakeWS([_ev("ev_1", 1, site_id="OTHER")])
    with pytest.raises(AssertionError, match="site_id"):
        receive_session_events(ws, ["ev_1"], expected_site_id="site_1")
    ws = _FakeWS([_ev("ev_1", 1, cursor=999999)])
    with pytest.raises(AssertionError, match="cursor"):
        receive_session_events(
            ws, ["ev_1"], expected_frames=[{"event_id": "ev_1", "cursor": 10}]
        )
    ws = _FakeWS([_ev("ev_1", "missing")])
    with pytest.raises(AssertionError, match="delivery_attempt"):
        receive_session_events(ws, ["ev_1"])


def test_receive_session_events_rejects_out_of_order_and_wrong_type():
    ws = _FakeWS([_ev("ev_2", 1, cursor=11)])
    with pytest.raises(AssertionError, match="in order"):
        receive_session_events(ws, ["ev_1", "ev_2"])
    ws = _FakeWS([_ack()])
    with pytest.raises(AssertionError, match="Expected session_events"):
        receive_session_events(ws, ["ev_1"])


def test_receive_session_events_retry_caps():
    frames = [_ev("ev_1", 1)] + [
        _ev("ev_1", attempt) for attempt in (2, 3, 4, 5, 6)
    ]
    with pytest.raises(AssertionError, match="more than 4 retries"):
        receive_session_events(_FakeWS(frames), ["ev_1", "ev_2"])
    frames = [_ev("ev_1", 1), _ev("ev_1", 2), _ev("ev_1", 3)]
    with pytest.raises(AssertionError, match="more than 1 total"):
        receive_session_events(
            _FakeWS(frames), ["ev_1", "ev_2"], max_total_retries=1
        )


def test_receive_session_events_deadline_with_diagnostics():
    ws = _BlockingWS([_ev("ev_1", 1)])
    with pytest.raises(AssertionError, match="poisoned") as excinfo:
        receive_session_events(ws, ["ev_1", "ev_2"], timeout=0.3)
    assert "ev_1" in str(excinfo.value)  # collected-so-far diagnostics
    ws.release.set()
    time.sleep(0.05)


# --- receive_distinct_session_events ---------------------------------------


def test_receive_distinct_session_events_skips_duplicates():
    ws = _FakeWS(
        [
            _ev("ev_1", 1, cursor=10, session_id="s1"),
            _ev("ev_1", 2, cursor=10, session_id="s1"),
            _ev("ev_2", 1, cursor=11, session_id="s2"),
        ]
    )
    frames = receive_distinct_session_events(
        ws,
        2,
        expected_event_ids=["ev_1", "ev_2"],
        expected_site_id="site_1",
        expected_frames=[
            {"event_id": "ev_1", "session_id": "s1"},
            {"event_id": "ev_2", "session_id": "s2"},
        ],
    )
    assert [f["event_id"] for f in frames] == ["ev_1", "ev_2"]


def test_receive_distinct_session_events_rejects_unexpected_identity():
    ws = _FakeWS([_ev("zzz", 1), _ev("aaa", 1, cursor=11)])
    with pytest.raises(AssertionError, match="Unexpected session_event 'zzz'"):
        receive_distinct_session_events(
            ws, 2, expected_event_ids=["ev_1", "ev_2"]
        )


def test_receive_distinct_session_events_rejects_fresh_duplicate():
    ws = _FakeWS([_ev("ev_1", 1), _ev("ev_1", 1), _ev("ev_2", 1, cursor=11)])
    with pytest.raises(AssertionError, match="fresh attempt-1"):
        receive_distinct_session_events(
            ws, 2, expected_event_ids=["ev_1", "ev_2"]
        )


def test_receive_distinct_session_events_deadline():
    ws = _BlockingWS()
    with pytest.raises(AssertionError, match="Timed out.*poisoned"):
        receive_distinct_session_events(ws, 2, timeout=0.3)
    ws.release.set()
    time.sleep(0.05)


# --- shared validation ------------------------------------------------------


def test_helpers_reject_loosened_caps_and_bad_timeouts():
    with pytest.raises(ValueError, match="max_retries_per_event"):
        receive_ack_ok(_FakeWS([_ack()]), max_retries_per_event=5)
    with pytest.raises(ValueError, match="max_total_retries"):
        receive_ack_ok(
            _FakeWS([_ack()]),
            retry_event_ids=["ev_1"],
            max_total_retries=51,
        )
    for bad_timeout in (0, -1, float("inf"), float("nan"), True):
        with pytest.raises(ValueError, match="timeout"):
            receive_session_events(
                _FakeWS([_ev("ev_1", 1)]), ["ev_1"], timeout=bad_timeout
            )
    with pytest.raises(ValueError, match="non-empty"):
        receive_session_events(_FakeWS([]), [])
    with pytest.raises(ValueError, match="duplicates"):
        receive_session_events(_FakeWS([]), ["ev_1", "ev_1"])
    with pytest.raises(ValueError, match="count"):
        receive_distinct_session_events(_FakeWS([]), 0)
    with pytest.raises(ValueError, match="expected_event_ids has 1"):
        receive_distinct_session_events(
            _FakeWS([]), 2, expected_event_ids=["ev_1"]
        )


def test_helpers_reject_malformed_frames_and_receive_errors():
    with pytest.raises(AssertionError, match="non-object"):
        receive_ack_ok(_FakeWS([["not", "a", "dict"]]))
    with pytest.raises(AssertionError, match="Receive failed") as excinfo:
        receive_ack_ok(_FakeWS([]))  # fake raises IndexError
    assert isinstance(excinfo.value.__cause__, IndexError)


def test_async_wait_until_condition_and_timeout():
    state = {"ready": False}

    async def _flip():
        await asyncio.sleep(0.05)
        state["ready"] = True

    async def _scenario():
        task = asyncio.create_task(_flip())
        await async_wait_until(lambda: state["ready"], timeout=2.0, description="flip")
        await task
        with pytest.raises(AssertionError, match="never happens"):
            await async_wait_until(
                lambda: False, timeout=0.1, description="never happens"
            )

    asyncio.run(_scenario())


def test_clean_child_env_strips_proxies():
    cleaned = clean_child_env(
        {
            "HTTP_PROXY": "http://proxy:3128",
            "ALL_PROXY": "http://proxy:3128",
            "NO_PROXY": "localhost,[::1]",
            "KEEP_ME": "1",
        }
    )
    assert "HTTP_PROXY" not in cleaned
    assert "ALL_PROXY" not in cleaned
    assert cleaned["NO_PROXY"] == "127.0.0.1,localhost"
    assert cleaned["KEEP_ME"] == "1"
