"""Shadow gate API (Mode A): log would-be decisions, enforce nothing."""
import os, time
from typing import Optional, Dict
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from apps.api.auth import AdminPrincipal, extract_client_ip, record_audit_log, require_admin
from packages.database.db import get_db
from packages.database.models import GateShadowDecisionRecord, _utcnow
from packages.gate.shadow import ShadowGate

router = APIRouter(prefix="/api/v1/gate", tags=["ShadowGate"])

def _gate():
    secret = os.getenv("SENTINEL_GATE_SECRET", "").strip() or os.getenv("ADMIN_SESSION_SECRET", "").strip()
    return ShadowGate(secret) if secret else None

class EvaluateRequest(BaseModel):
    tenant: str; session_id: str; endpoint: str; protected_action: str = "seat_hold"
    probabilities: Optional[Dict[str, float]] = None
    model_version: str = "unversioned"
    # Deliberately no client label/action field: extra fields are ignored by policy.

class RedeemRequest(BaseModel):
    tenant: str; session_id: str; endpoint: str; decision_token: dict
    reservation_outcome: Optional[str] = None  # recorded only, never changed

@router.post("/evaluate")
def evaluate(req: EvaluateRequest, request: Request, db: Session = Depends(get_db),
             admin: AdminPrincipal = Depends(require_admin)):
    gate = _gate()
    if gate is None:
        return {"mode": "shadow", "enforced": False, "reservation_unchanged": True,
                "would_action": "challenge", "failure_state": "gate_unconfigured"}
    result = gate.evaluate(tenant=req.tenant, session_id=req.session_id,
        endpoint=req.endpoint, protected_action=req.protected_action,
        probabilities=req.probabilities, model_version=req.model_version)
    p = result["decision_token"]["payload"]
    db.add(GateShadowDecisionRecord(tenant=req.tenant, session_id=req.session_id,
        endpoint=req.endpoint, protected_action=req.protected_action, mode="shadow",
        label=result["label"], would_action=result["would_action"], enforced=False,
        risk=result["risk"], model_version=req.model_version,
        policy_version=result["policy_version"], nonce=p["nonce"], status="issued",
        failure_state=result["failure_state"], latency_ms=result["latency_ms"]))
    record_audit_log(db, actor=admin.username, auth_method=admin.auth_method,
        action="gate.shadow_evaluate", target_type="session", target_id=req.session_id,
        details={"tenant": req.tenant, "would_action": result["would_action"],
                 "enforced": False, "model_version": req.model_version},
        client_ip=extract_client_ip(request))
    try:
        db.commit()
    except Exception:
        db.rollback()
        return {"mode": "shadow", "enforced": False, "reservation_unchanged": True,
                "would_action": result["would_action"],
                "failure_state": "audit_write_failed"}
    return result

@router.post("/redeem")
def redeem(req: RedeemRequest, request: Request, db: Session = Depends(get_db),
           admin: AdminPrincipal = Depends(require_admin)):
    """Verify + audit only. Invalid/replayed tokens still do not block."""
    gate = _gate(); payload = error = None
    if gate is None: error = "gate_unconfigured"
    else: payload, error = gate.verify(req.decision_token, tenant=req.tenant,
                                       session_id=req.session_id, endpoint=req.endpoint)
    if payload and not error:
        # Atomic single-use transition: concurrent redeems, exactly one wins.
        updated = (db.query(GateShadowDecisionRecord)
            .filter_by(nonce=payload["nonce"], status="issued")
            .update({"status": "redeemed", "redeemed_at": _utcnow()},
                    synchronize_session=False))
        if updated != 1:
            exists = db.query(GateShadowDecisionRecord).filter_by(
                nonce=payload["nonce"]).first()
            error = "replayed token" if exists else "unknown nonce"
    record_audit_log(db, actor=admin.username, auth_method=admin.auth_method,
        action="gate.shadow_redeem", target_type="session", target_id=req.session_id,
        details={"tenant": req.tenant, "valid": error is None, "error": error,
                 "enforced": False, "reservation_outcome": req.reservation_outcome},
        client_ip=extract_client_ip(request),
        status_value="success" if error is None else "failure")
    try:
        db.commit()
    except Exception:
        db.rollback(); error = "audit_write_failed"
    return {"mode": "shadow", "valid": error is None, "error": error,
            "enforced": False, "reservation_unchanged": True,
            "would_action": payload.get("would_action") if payload else None}
