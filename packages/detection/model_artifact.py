"""
Integrity-checked model artifact loading.

Model artifacts are joblib/pickle files: unpickling a tampered file is
arbitrary code execution. Before any unpickling we verify a SHA-256 digest
when one is available, in priority order:

1. ``MODEL_ARTIFACT_SHA256`` environment variable (operator-pinned digest;
   strongest, because it does not live next to the artifact).
2. A sidecar ``<artifact>.sha256`` file written next to the artifact by the
   training scripts (protects against accidental corruption and against
   replacing only the artifact). The shipped artifact includes a sidecar.

If a digest is available and does not match, loading is refused. If no
digest is available the artifact is loaded as before (legacy behaviour) --
operators should pin ``MODEL_ARTIFACT_SHA256`` in production. Note that an
attacker who can write both the artifact and its sidecar can still defeat
(2); only (1) or signed artifacts close that hole. Pickle loading of a
fully attacker-controlled artifact remains unsafe by design.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Union


class ModelArtifactIntegrityError(RuntimeError):
    """Raised when a model artifact fails SHA-256 verification."""


def sha256_of_file(path: Union[str, Path]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def expected_digest(path: Union[str, Path]) -> str | None:
    pinned = os.getenv("MODEL_ARTIFACT_SHA256", "").strip().lower()
    if pinned:
        return pinned
    sidecar = Path(str(path) + ".sha256")
    try:
        if sidecar.is_file():
            # Accept "hexdigest" or sha256sum format "hexdigest  filename".
            token = sidecar.read_text(encoding="utf-8").strip().split()
            if token:
                return token[0].lower()
    except OSError:
        return None
    return None


def verify_artifact(path: Union[str, Path]) -> None:
    """Raise ModelArtifactIntegrityError if a known digest does not match."""
    expected = expected_digest(path)
    if expected is None:
        return
    actual = sha256_of_file(path)
    if actual != expected:
        raise ModelArtifactIntegrityError(
            f"Model artifact integrity check failed for {path}: "
            f"expected sha256 {expected}, got {actual}. Refusing to unpickle."
        )


def load_artifact(path: Union[str, Path]):
    """Verify integrity (when a digest is known), then unpickle."""
    verify_artifact(path)
    try:
        import joblib
    except ImportError:
        import pickle

        with open(path, "rb") as fh:
            return pickle.load(fh)  # noqa: S301 - integrity verified above
    return joblib.load(path)


def write_sidecar(path: Union[str, Path]) -> str:
    """Write ``<path>.sha256`` for a freshly saved artifact; return digest."""
    digest = sha256_of_file(path)
    Path(str(path) + ".sha256").write_text(
        f"{digest}  {Path(path).name}\n", encoding="utf-8"
    )
    return digest
