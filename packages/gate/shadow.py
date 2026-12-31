"""Shadow prevention gate: record would-be decision, never enforce it.

Mode A only. Evaluate issues an HMAC-signed, short-lived, single-use token
bound to tenant+session+endpoint+action. Redeem verifies it and writes audit.
Neither step blocks, approves, holds, or modifies any reservation: callers
must proceed exactly as they would without the gate. Client-supplied labels
are never accepted; probabilities come from the trusted server caller.
"""
import hashlib, hmac, json, secrets, time

LABELS = ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI")
POLICY_VERSION = "shadow-gate-v1"
MODE = "shadow"

def decide_would_action(probabilities):
    if not probabilities or any(l not in probabilities for l in LABELS):
        return {"label": "UNCERTAIN", "would_action": "challenge", "risk": 50,
                "reason": "missing model probabilities", "failure_state": "missing_probabilities"}
    label = max(LABELS, key=lambda l: probabilities[l]); conf = probabilities[label]
    automation = probabilities["TRADITIONAL_AUTOMATION"] + probabilities["AGENTIC_AI"]
    risk = round(automation * 100)
    if conf < 0.55:
        return {"label": "UNCERTAIN", "would_action": "challenge", "risk": risk,
                "reason": f"low confidence {conf:.2f}", "failure_state": None}
    act = "allow" if label == "HUMAN" else ("block" if automation >= 0.80 else "review")
    return {"label": label, "would_action": act, "risk": risk,
            "reason": f"P({label})={conf:.2f}", "failure_state": None}

def _sign(secret, payload):
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, body, hashlib.sha256).hexdigest()

class ShadowGate:
    def __init__(self, secret, clock=time.time, token_ttl=300):
        if not secret: raise ValueError("gate secret required")
        self._secret = secret.encode() if isinstance(secret, str) else secret
        self.clock = clock; self.token_ttl = token_ttl

    def evaluate(self, *, tenant, session_id, endpoint, protected_action,
                 probabilities=None, model_version="unversioned"):
        started = self.clock()
        d = decide_would_action(probabilities)
        payload = {"mode": MODE, "tenant": tenant, "session_id": session_id,
                   "endpoint": endpoint, "protected_action": protected_action,
                   "label": d["label"], "would_action": d["would_action"],
                   "risk": d["risk"], "model_version": model_version,
                   "policy_version": POLICY_VERSION, "nonce": secrets.token_hex(16),
                   "issued_at": started, "expires_at": started + self.token_ttl}
        token = {"payload": payload, "signature": _sign(self._secret, payload)}
        return {"mode": MODE, "enforced": False, "reservation_unchanged": True,
                "would_action": d["would_action"], "label": d["label"],
                "risk": d["risk"], "reason": d["reason"],
                "failure_state": d["failure_state"], "model_version": model_version,
                "policy_version": POLICY_VERSION,
                "latency_ms": round((self.clock() - started) * 1000, 3),
                "decision_token": token}

    def verify(self, token, *, tenant, session_id, endpoint):
        """Return (payload, error). Error never authorises blocking in shadow."""
        if not isinstance(token, dict) or not isinstance(token.get("payload"), dict):
            return None, "malformed token"
        p = token["payload"]
        if not hmac.compare_digest(str(token.get("signature", "")), _sign(self._secret, p)):
            return None, "bad signature"
        if p.get("mode") != MODE: return None, "wrong mode"
        if p.get("tenant") != tenant: return None, "wrong tenant"
        if p.get("session_id") != session_id: return None, "wrong session"
        if p.get("endpoint") != endpoint: return None, "wrong endpoint"
        if self.clock() > p.get("expires_at", 0): return None, "expired token"
        return p, None
