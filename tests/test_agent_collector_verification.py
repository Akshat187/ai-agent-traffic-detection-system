"""
TEST ONLY — FAKE BACKEND DATA (NOT A GENUINE GATE 2 AGENT JOURNEY).

Verifies ``scripts/collectors/run_agent_collectors.py`` journey accounting logic:
  - Per-visit real HTTP 2xx ack (queued beacons never count as persistence)
  - Predecessor chain integrity (missing, mismatch, self-loop, cycle, pending)
  - ``expected == persisted == exported == retrieved == verified``
  - ``missing``, ``duplicates`` (expected / chunk ack / persisted / exported),
    ``extra_persisted_ids``, and ``broken_predecessor`` counts
  - Event count parity and SHA-256 (file + canonical telemetry) verification
  - ``verify_captured_journey`` HTTP client orchestration with fake backend
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

from scripts.collectors.run_agent_collectors import (
    _canonical_sha256,
    _extract_telemetry_slice,
    _record_session_ack_response,
    verify_captured_journey,
    verify_journey_records,
)


def _sample_telemetry(seed: int) -> Dict[str, Any]:
    return {
        "browser_signals": {"webdriver": False, "screen_w": 1280, "screen_h": 800},
        "mouse_events": [{"x": seed * 10, "y": 20, "t": 100 + seed, "type": "move"}],
        "keyboard_events": [{"t": 200, "interval": 120, "hold": 60, "is_paste": False}],
        "scroll_events": [{"t": 300, "scroll_y": 200, "delta_y": 200}],
        "click_events": [{"x": 50, "y": 60, "t": 400, "target_category": "button"}],
        "task_actions": [{"action": "page_inspected", "t": 450}],
    }


def _build_happy_fixture(tmp_path: Path):
    """TEST ONLY: builds a 3-visit fake journey with matching ack/persisted/exported/retrieved."""
    jid = "journey_test_only_001"
    sids = ["visit_test_001", "visit_test_002", "visit_test_003"]
    expected: List[Dict[str, Any]] = []
    acks: List[Dict[str, Any]] = []
    persisted: List[Dict[str, Any]] = []
    exported_paths: List[Path] = []
    retrieved: Dict[str, Dict[str, Any]] = {}

    for idx, sid in enumerate(sids):
        prev = None if idx == 0 else sids[idx - 1]
        telem = _sample_telemetry(idx + 1)
        expected.append({
            "session_id": sid,
            "previous_visit_id": prev,
            "journey_id": jid,
            "expected_event_counts": {
                "mouse_events": 1,
                "keyboard_events": 1,
                "scroll_events": 1,
                "click_events": 1,
                "task_actions": 1,
                "total": 5,
            },
        })
        # Two chunks (seq=1, seq=2) for visit 2 + one deduplicated retry must NOT count as duplicate visits
        acks.append({
            "status_code": 200,
            "beacon_queued": False,
            "response_body": {"session_id": sid, "page_visit_id": sid, "seq": 1, "duplicate": False},
        })
        if idx == 1:
            acks.append({
                "status_code": 200,
                "beacon_queued": False,
                "response_body": {"session_id": sid, "page_visit_id": sid, "seq": 2, "duplicate": False},
            })
            acks.append({
                "status_code": 200,
                "beacon_queued": False,
                "response_body": {"session_id": sid, "page_visit_id": sid, "seq": 2, "duplicate": True},
            })
        meta = {
            "session_id": sid,
            "page_visit_id": sid,
            "journey_id": jid,
            "previous_visit_id": prev,
            "client_context": {"chain_status": "complete", "pending_previous_visit_id": ""},
        }
        persisted.append(meta)
        export_doc = {**meta, **telem, "is_synthetic": True, "test_only_fixture": True}
        out = tmp_path / f"{sid}.json"
        out.write_text(json.dumps(export_doc, indent=2), encoding="utf-8")
        exported_paths.append(out)
        retrieved[sid] = {"session": meta, "telemetry": telem, "features": {}, "verdict": {}}

    return jid, expected, acks, persisted, exported_paths, retrieved


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any, url: str = "", method: str = "GET"):
        self.status_code = status_code
        self.status = status_code
        self._payload = payload
        self.url = url
        self.request = type("_Req", (), {"method": method})()

    def json(self):
        return self._payload


class _FakeHttpClient:
    """TEST ONLY: fake backend HTTP client (never hits network or production)."""

    def __init__(self, persisted: List[Dict[str, Any]], retrieved: Dict[str, Dict[str, Any]]):
        self._persisted = persisted
        self._retrieved = retrieved

    def get(self, url: str):
        if "/api/v1/sessions?" in url:
            return _FakeResponse(200, self._persisted, url=url)
        sid = url.rstrip("/").split("/")[-1]
        if sid in self._retrieved:
            return _FakeResponse(200, self._retrieved[sid], url=url)
        return _FakeResponse(404, {"detail": "not found"}, url=url)


def test_happy_path_all_counts_equal_and_sha256_verified(tmp_path: Path):
    jid, expected, acks, persisted, exported_paths, retrieved = _build_happy_fixture(tmp_path)
    report = verify_journey_records(
        expected_visits=expected,
        acks=acks,
        persisted_sessions=persisted,
        exported_paths=exported_paths,
        retrieved_details=retrieved,
        journey_id=jid,
    )
    assert report["passed"] is True
    assert report["expected"] == 3
    assert report["acked"] == 3
    assert report["persisted"] == 3
    assert report["exported"] == 3
    assert report["retrieved"] == 3
    assert report["verified"] == 3
    assert report["missing"] == 0
    assert report["duplicates"] == 0
    assert report["broken_predecessor"] == 0
    assert report["deduplicated_ack_retries"] == 1
    assert report["all_counts_equal"] is True
    assert report["all_acked"] is True
    assert report["all_sha256_match"] is True
    for sid, out in zip([e["session_id"] for e in expected], exported_paths):
        entry = report["sha256"][sid]
        assert entry["match"] is True
        assert entry["file_sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
        expected_hash = _canonical_sha256(_extract_telemetry_slice(retrieved[sid]))
        assert entry["retrieved_telemetry_sha256"] == expected_hash


def test_queued_beacon_never_counts_as_server_ack_or_persistence(tmp_path: Path):
    jid, expected, acks, persisted, exported_paths, retrieved = _build_happy_fixture(tmp_path)
    # Replace visit 3's real HTTP ack with a queued beacon (must FAIL)
    acks_bad = [a for a in acks if a["response_body"]["session_id"] != "visit_test_003"]
    acks_bad.append({"session_id": "visit_test_003", "beacon_queued": True, "status_code": 200})

    report = verify_journey_records(
        expected_visits=expected,
        acks=acks_bad,
        persisted_sessions=persisted,
        exported_paths=exported_paths,
        retrieved_details=retrieved,
        journey_id=jid,
    )
    assert report["passed"] is False
    assert report["acked"] == 2
    assert report["verified"] == 2
    assert report["missing"] == 1
    assert report["missing_ack_ids"] == ["visit_test_003"]
    assert report["unacked_beacon_only_ids"] == ["visit_test_003"]
    assert report["all_acked"] is False
    assert report["all_counts_equal"] is False


def test_broken_predecessor_pending_chain_and_cycle_detected(tmp_path: Path):
    jid, expected, acks, persisted, exported_paths, retrieved = _build_happy_fixture(tmp_path)
    # Break visit 2 predecessor in retrieved payload and mark visit 3 pending
    retrieved["visit_test_002"]["session"] = dict(retrieved["visit_test_002"]["session"], previous_visit_id="missing_prev")
    persisted[2] = dict(
        persisted[2],
        client_context={"chain_status": "pending", "pending_previous_visit_id": "visit_test_002"},
    )

    report = verify_journey_records(
        expected_visits=expected,
        acks=acks,
        persisted_sessions=persisted,
        exported_paths=exported_paths,
        retrieved_details=retrieved,
        journey_id=jid,
    )
    assert report["passed"] is False
    assert report["broken_predecessor"] == 2
    assert any(
        d["session_id"] == "visit_test_002"
        and any("retrieved_predecessor_mismatch" in i for i in d["issues"])
        for d in report["broken_predecessor_details"]
    )
    assert any(
        d["session_id"] == "visit_test_003"
        and "persisted_chain_status:pending" in d["issues"]
        for d in report["broken_predecessor_details"]
    )

    # Cycle detection (visit 1 -> visit 2 -> visit 1)
    cyc_expected = [
        {"session_id": "cyc_a", "previous_visit_id": "cyc_b"},
        {"session_id": "cyc_b", "previous_visit_id": "cyc_a"},
    ]
    cyc_report = verify_journey_records(
        expected_visits=cyc_expected,
        acks=[],
        persisted_sessions=[],
        exported_paths=[],
        retrieved_details={},
    )
    assert cyc_report["passed"] is False
    assert any("cycle_detected" in d["issues"] for d in cyc_report["broken_predecessor_details"])


def test_duplicates_missing_extra_and_sha_event_mismatch_detected(tmp_path: Path):
    jid, expected, acks, persisted, exported_paths, retrieved = _build_happy_fixture(tmp_path)
    # Introduce duplicate expected, duplicate persisted, duplicate exported, duplicate non-dedup chunk ack
    dup_expected = [*expected, expected[0]]
    dup_persisted = [*persisted, persisted[0], {"session_id": "orphan_visit", "journey_id": jid, "previous_visit_id": None}]
    dup_exported = [*exported_paths, exported_paths[0]]
    dup_acks = [*acks, {"status_code": 200, "beacon_queued": False, "response_body": {"session_id": "visit_test_001", "seq": 1, "duplicate": False}}]

    # Tamper retrieved telemetry event count & hash for visit 1
    retrieved["visit_test_001"]["telemetry"]["click_events"].append({"x": 99, "y": 99, "t": 999, "target_category": "link"})

    # Drop visit 3 export file
    reduced_exports = [p for p in dup_exported if "visit_test_003" not in p.name]

    report = verify_journey_records(
        expected_visits=dup_expected,
        acks=dup_acks,
        persisted_sessions=dup_persisted,
        exported_paths=reduced_exports,
        retrieved_details=retrieved,
        journey_id=jid,
    )
    assert report["passed"] is False
    assert report["duplicate_expected_ids"] == ["visit_test_001"]
    assert report["duplicate_persisted_ids"] == ["visit_test_001"]
    assert report["duplicate_exported_ids"] == ["visit_test_001"]
    assert report["duplicate_ack_chunk_keys"] == ["visit_test_001:seq=1"]
    assert report["duplicates"] == 4
    assert report["extra_persisted_ids"] == ["orphan_visit"]
    assert report["missing_exported_ids"] == ["visit_test_003"]
    assert report["sha256"]["visit_test_001"]["match"] is False
    assert len(report["event_count_mismatches"]) >= 1


def test_empty_expected_visits_never_vacuously_passes():
    report = verify_journey_records(
        expected_visits=[],
        acks=[],
        persisted_sessions=[],
        exported_paths=[],
        retrieved_details={},
    )
    assert report["passed"] is False
    assert "no_expected_visits" in report["errors"]


def test_verify_captured_journey_with_fake_backend_and_ack_listener(tmp_path: Path):
    jid, expected, acks, persisted, exported_paths, retrieved = _build_happy_fixture(tmp_path)
    fake_client = _FakeHttpClient(persisted, retrieved)
    report = verify_captured_journey(
        base_url="http://fake-backend.test",
        expected_visits=expected,
        acks=acks,
        exported_paths=exported_paths,
        journey_id=jid,
        http_client=fake_client,
        retries=1,
    )
    assert report["passed"] is True
    assert report["expected"] == report["persisted"] == report["exported"] == report["retrieved"] == report["verified"] == 3

    # Also verify Playwright response listener captures only POST /api/v1/sessions
    captured: List[Dict[str, Any]] = []
    _record_session_ack_response(
        _FakeResponse(200, {"session_id": "v_ok", "seq": 1, "duplicate": False}, url="http://fake.test/api/v1/sessions", method="POST"),
        captured,
    )
    _record_session_ack_response(
        _FakeResponse(200, {"session_id": "ignored"}, url="http://fake.test/api/v1/sessions", method="GET"),
        captured,
    )
    _record_session_ack_response(
        _FakeResponse(200, {"ok": True}, url="http://fake.test/api/v1/stats/overview", method="POST"),
        captured,
    )
    assert len(captured) == 1
    assert captured[0]["session_id"] == "v_ok"
    assert captured[0]["status_code"] == 200
    assert captured[0]["beacon_queued"] is False
