# Shadow Gate (Mode A)

Server records would-be Allow/Challenge/Review/Block decisions. It never
blocks, approves, holds, or modifies a reservation.

- `POST /api/v1/gate/evaluate` (admin-authenticated trusted server caller):
  probabilities in, signed short-lived single-use token out, bound to
  tenant+session+endpoint+action, model/policy version, nonce, expiry.
  Client-supplied label/action fields are ignored.
- `POST /api/v1/gate/redeem`: verifies signature/expiry/binding/replay,
  writes audit (`gate_shadow_decisions` + `admin_audit_logs`), returns
  `enforced:false, reservation_unchanged:true`. Invalid/replayed tokens
  are recorded, never used to block in shadow mode.
- Secret: `SENTINEL_GATE_SECRET` (falls back to `ADMIN_SESSION_SECRET`);
  unconfigured gate returns shadow challenge + failure_state, still unenforced.
- Promotion to challenge/block requires separate Akshat approval and
  measured human false-positive evidence. Not implemented here.
