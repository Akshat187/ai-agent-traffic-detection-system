"""
Integrity-checked model artifact loading.

Model artifacts are joblib/pickle files: unpickling a tampered file is
arbitrary code execution. Before any unpickling we verify a SHA-256 digest,
in priority order:

1. ``MODEL_ARTIFACT_SHA256`` environment variable (operator-pinned digest;
   strongest, because it does not live next to the artifact). When a pin is
   set it is authoritative: the sidecar is not consulted at all, so a
   missing/stale sidecar cannot weaken or break a pinned deployment. A
   malformed pin (not exactly 64 hex chars) is refused with a clear error
   rather than silently falling back to the sidecar.
2. A sidecar ``<artifact>.sha256`` file written next to the artifact by the
   training scripts (protects against accidental corruption and against
   replacing only the artifact). The shipped artifact includes a sidecar.

Fail closed: if neither a pin nor a usable sidecar digest is available --
sidecar missing, empty, whitespace-only, not a regular file (e.g. a
directory), or unreadable -- loading is REFUSED. Deleting or truncating
the sidecar must not turn a verified artifact into an unverified unpickle.
The only escape hatch is the explicit development allowance
``ALLOW_UNVERIFIED_MODEL_ARTIFACT=true`` (default false; never set it in
production), which permits loading when no digest is available and reports
that fact so callers can surface a degraded status. The allowance never
waives a digest that is present but malformed or mismatched: that is
evidence of tampering/corruption, not of a legacy artifact.

Note that an attacker who can write both the artifact and its sidecar can
still defeat (2); only (1) or signed artifacts close that hole. Pickle
loading of a fully attacker-controlled artifact remains unsafe by design.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Union

logger = logging.getLogger("websense.model_artifact")

ALLOW_UNVERIFIED_ENV = "ALLOW_UNVERIFIED_MODEL_ARTIFACT"
PIN_ENV = "MODEL_ARTIFACT_SHA256"

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_TRUTHY = {"1", "true", "yes", "on"}

# verify_artifact() return values: how the artifact was (or was not) verified.
VERIFIED_PINNED = "pinned"
VERIFIED_SIDECAR = "sidecar"
UNVERIFIED_ALLOWED = "unverified_allowed"


class ModelArtifactIntegrityError(RuntimeError):
    """Raised when a model artifact fails SHA-256 verification."""


def allow_unverified_artifact() -> bool:
    """True only on an explicit opt-in; anything unrecognised stays secure."""
    return os.getenv(ALLOW_UNVERIFIED_ENV, "").strip().lower() in _TRUTHY


def sha256_of_file(path: Union[str, Path]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _pinned_digest() -> str | None:
    pinned = os.getenv(PIN_ENV, "").strip().lower()
    if not pinned:
        return None
    if not _DIGEST_RE.match(pinned):
        raise ModelArtifactIntegrityError(
            f"{PIN_ENV} is set but malformed (expected exactly 64 hex "
            f"characters, got {len(pinned)} chars). Refusing to unpickle; "
            f"fix or unset {PIN_ENV}."
        )
    return pinned


def _sidecar_digest(path: Union[str, Path]) -> tuple[str | None, str | None]:
    """Return (digest, unavailable_reason).

    Exactly one is set: a well-formed digest, or the reason no usable
    digest is available. A present-but-malformed token raises instead --
    it is never treated as "no digest".
    """
    sidecar = Path(str(path) + ".sha256")
    try:
        if not sidecar.is_file():
            if sidecar.exists() or sidecar.is_symlink():
                return None, f"sidecar {sidecar} is not a regular file"
            return None, f"sidecar {sidecar} is missing"
        text = sidecar.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, f"sidecar {sidecar} is unreadable ({exc})"
    tokens = text.split()
    if not tokens:
        return None, f"sidecar {sidecar} is empty"
    # Accept "hexdigest" or sha256sum format "hexdigest  filename".
    token = tokens[0].lower()
    if not _DIGEST_RE.match(token):
        raise ModelArtifactIntegrityError(
            f"Model artifact integrity check failed for {path}: sidecar "
            f"{sidecar} does not contain a valid sha256 digest. "
            "Refusing to unpickle."
        )
    return token, None


def expected_digest(path: Union[str, Path]) -> str | None:
    """The digest the artifact must match, or None if none is available.

    Pin takes precedence over sidecar. Raises ModelArtifactIntegrityError
    for a malformed pin or malformed sidecar token.
    """
    pinned = _pinned_digest()
    if pinned is not None:
        return pinned
    digest, _reason = _sidecar_digest(path)
    return digest


def verify_artifact(path: Union[str, Path]) -> str:
    """Verify the artifact digest before unpickling; fail closed.

    Returns how verification happened: "pinned", "sidecar", or
    "unverified_allowed" (only under the explicit dev allowance).
    Raises ModelArtifactIntegrityError on mismatch, on malformed
    pin/sidecar, and -- by default -- when no digest is available at all.
    """
    pinned = _pinned_digest()
    if pinned is not None:
        expected, source = pinned, VERIFIED_PINNED
    else:
        expected, unavailable = _sidecar_digest(path)
        source = VERIFIED_SIDECAR
        if expected is None:
            if allow_unverified_artifact():
                logger.warning(
                    "Loading model artifact %s WITHOUT integrity verification "
                    "(%s; %s=true). Development allowance only -- never in "
                    "production.",
                    path,
                    unavailable,
                    ALLOW_UNVERIFIED_ENV,
                )
                return UNVERIFIED_ALLOWED
            raise ModelArtifactIntegrityError(
                f"Model artifact integrity check failed for {path}: no "
                f"usable digest available ({unavailable}) and {PIN_ENV} is "
                f"not set. Refusing to unpickle an unverified artifact. "
                f"Restore the sidecar, pin {PIN_ENV}, or -- development "
                f"only -- set {ALLOW_UNVERIFIED_ENV}=true."
            )
    actual = sha256_of_file(path)
    if actual != expected:
        raise ModelArtifactIntegrityError(
            f"Model artifact integrity check failed for {path}: "
            f"expected sha256 {expected}, got {actual}. Refusing to unpickle."
        )
    return source


def load_artifact(path: Union[str, Path]):
    """Verify integrity (fail closed), then unpickle."""
    verify_artifact(path)
    try:
        import joblib
    except ImportError:
        import pickle

        with open(path, "rb") as fh:
            return pickle.load(fh)  # noqa: S301 - integrity verified above
    return joblib.load(path)


def _atomic_replace_bytes(target: Path, data: bytes) -> None:
    """Write data to target via a same-directory temp file + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=target.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_sidecar(path: Union[str, Path]) -> str:
    """Atomically write ``<path>.sha256`` for a saved artifact; return digest."""
    path = Path(path)
    digest = sha256_of_file(path)
    _atomic_replace_bytes(
        Path(str(path) + ".sha256"),
        f"{digest}  {path.name}\n".encode("utf-8"),
    )
    return digest


def save_artifact(path: Union[str, Path], artifact) -> str:
    """Persist an artifact and its sidecar as a consistent pair; return digest.

    The artifact is dumped to a same-directory temp file and its digest is
    computed before anything live is touched. The artifact is then moved
    into place with os.replace and the sidecar is atomically replaced
    immediately after. A crash between the two replaces leaves a digest
    mismatch, which fails closed on load -- never an unverified artifact
    paired with a stale-but-accepted sidecar, and never a half-written
    artifact at the live path.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        try:
            import joblib

            joblib.dump(artifact, tmp_path)
        except ImportError:
            import pickle

            with open(tmp_path, "wb") as fh:
                pickle.dump(artifact, fh)
                fh.flush()
                os.fsync(fh.fileno())
        digest = sha256_of_file(tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    _atomic_replace_bytes(
        Path(str(path) + ".sha256"),
        f"{digest}  {path.name}\n".encode("utf-8"),
    )
    return digest
