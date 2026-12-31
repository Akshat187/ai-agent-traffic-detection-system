"""Shadow gate: outcomes unchanged even for would-block/invalid/replay."""
from fastapi.testclient import TestClient
from apps.api.main import app
from tests.conftest import TEST_ADMIN_HEADERS
from packages.gate.shadow import ShadowGate

client = TestClient(app)
BOT = {"HUMAN": 0.02, "TRADITIONAL_AUTOMATION": 0.93, "AGENTIC_AI": 0.05}
HUMAN = {"HUMAN": 0.95, "TRADITIONAL_AUTOMATION": 0.03, "AGENTIC_AI": 0.02}

def _evaluate(probs, session="s1", **extra):
    body = {"tenant": "demo", "session_id": session, "endpoint": "/book",
            "protected_action": "seat_hold", "probabilities": probs,
            "model_version": "test-v1", **extra}
    r = client.post("/api/v1/gate/evaluate", json=body, headers=TEST_ADMIN_HEADERS)
    assert r.status_code == 200, r.text
    return r.json()

def _redeem(token, session="s1", endpoint="/book", outcome="booked"):
    r = client.post("/api/v1/gate/redeem", headers=TEST_ADMIN_HEADERS, json={
        "tenant": "demo", "session_id": session, "endpoint": endpoint,
        "decision_token": token, "reservation_outcome": outcome})
    assert r.status_code == 200, r.text
    return r.json()

def test_would_block_does_not_block_reservation():
    seat = {"booked": False}
    result = _evaluate(BOT, session="bot1", label="HUMAN", action="allow")  # client label ignored
    assert result["would_action"] == "block" and result["enforced"] is False
    redeemed = _redeem(result["decision_token"], session="bot1")
    assert redeemed["valid"] is True and redeemed["reservation_unchanged"] is True
    seat["booked"] = True  # caller proceeds exactly as without gate
    assert seat["booked"] is True

def test_human_allow_and_replay_rejected_but_unenforced():
    result = _evaluate(HUMAN, session="human1")
    assert result["would_action"] == "allow"
    assert _redeem(result["decision_token"], session="human1")["valid"] is True
    replay = _redeem(result["decision_token"], session="human1")
    assert replay["valid"] is False and replay["error"] == "replayed token"
    assert replay["enforced"] is False and replay["reservation_unchanged"] is True
    assert _redeem(result["decision_token"], session="human1")["valid"] is False

def test_forged_wrong_session_endpoint_expired_unenforced():
    result = _evaluate(HUMAN, session="human2"); token = result["decision_token"]
    forged = {"payload": dict(token["payload"], would_action="allow"), "signature": "0"*64}
    assert _redeem(forged, session="human2")["valid"] is False
    assert _redeem(token, session="other")["error"] == "wrong session"
    assert _redeem(token, session="human2", endpoint="/pay")["error"] == "wrong endpoint"
    gate = ShadowGate("x", clock=lambda: 1000, token_ttl=10)
    old = gate.evaluate(tenant="demo", session_id="s", endpoint="/book",
                        protected_action="seat_hold", probabilities=HUMAN)
    later = ShadowGate("x", clock=lambda: 2000)
    assert later.verify(old["decision_token"], tenant="demo", session_id="s",
                        endpoint="/book")[1] == "expired token"

def test_missing_probabilities_challenge_shadow_only():
    result = _evaluate(None, session="unknown1")
    assert result["would_action"] == "challenge"
    assert result["failure_state"] == "missing_probabilities"
    assert result["enforced"] is False

def test_unauthenticated_rejected():
    r = client.post("/api/v1/gate/evaluate", json={
        "tenant": "demo", "session_id": "s", "endpoint": "/book"})
    assert r.status_code in (401, 403)
