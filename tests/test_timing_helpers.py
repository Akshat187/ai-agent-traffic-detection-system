"""Unit tests for tests.timing_helpers (CI timing-flake hardening)."""

from __future__ import annotations

import asyncio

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


def test_receive_ack_ok_drains_named_retries_only():
    ws = _FakeWS(
        [
            {"type": "session_event", "event_id": "ev_1"},
            {"type": "session_event", "event_id": "ev_1"},
            {"type": "ack_ok", "acked": ["ev_1"], "cursor": 7},
        ]
    )
    frame = receive_ack_ok(ws, retry_event_ids=["ev_1"])
    assert frame["cursor"] == 7


def test_receive_ack_ok_rejects_unexpected_event():
    ws = _FakeWS([{"type": "session_event", "event_id": "ev_other"}])
    with pytest.raises(AssertionError, match="Expected ack_ok"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


def test_receive_ack_ok_rejects_unexpected_frame_type():
    ws = _FakeWS([{"type": "ws_status", "status": "degraded"}])
    with pytest.raises(AssertionError, match="Expected ack_ok"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"])


def test_receive_ack_ok_is_bounded():
    ws = _FakeWS([{"type": "session_event", "event_id": "ev_1"}] * 10)
    with pytest.raises(AssertionError, match="No ack_ok within 3 frames"):
        receive_ack_ok(ws, retry_event_ids=["ev_1"], max_frames=3)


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


def test_receive_session_events_skips_retry_duplicates_in_order():
    ws = _FakeWS(
        [
            {"type": "session_event", "event_id": "ev_1"},
            {"type": "session_event", "event_id": "ev_1"},  # ack retry
            {"type": "session_event", "event_id": "ev_2"},
        ]
    )
    frames = receive_session_events(ws, ["ev_1", "ev_2"])
    assert [f["event_id"] for f in frames] == ["ev_1", "ev_2"]


def test_receive_session_events_rejects_out_of_order_and_wrong_type():
    ws = _FakeWS([{"type": "session_event", "event_id": "ev_2"}])
    with pytest.raises(AssertionError, match="in order"):
        receive_session_events(ws, ["ev_1", "ev_2"])
    ws = _FakeWS([{"type": "ack_ok", "acked": []}])
    with pytest.raises(AssertionError, match="Expected session_event"):
        receive_session_events(ws, ["ev_1"])


def test_receive_distinct_session_events_skips_duplicates():
    ws = _FakeWS(
        [
            {"type": "session_event", "event_id": "ev_1"},
            {"type": "session_event", "event_id": "ev_1"},
            {"type": "session_event", "event_id": "ev_2"},
        ]
    )
    frames = receive_distinct_session_events(ws, 2)
    assert [f["event_id"] for f in frames] == ["ev_1", "ev_2"]
