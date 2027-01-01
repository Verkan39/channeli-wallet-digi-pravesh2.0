"""Issuer signers.

Every signer returns raw 64-byte ES256 signatures and verifies its own output
before returning it, so a misconfigured key can never publish a bad signature.
"""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from issuer.jose import ES256, der_to_raw, jwk_thumbprint, public_jwk, verify_es256

from .models import IssuerSigningKey


class SignerError(RuntimeError):
    """Raised when a signing key cannot be loaded or used safely."""


class Signer(Protocol):
    kid: str
    public_jwk: dict[str, str]
    algorithm: str

    def sign(self, signing_input: bytes) -> bytes: ...


class LocalFileSigner:
    """Signs with a P-256 private key held in a local PEM file (development).

    The file must be readable only by its owner (mode 0600 or stricter).
    """

    algorithm = ES256

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        try:
            mode = self.path.stat().st_mode
        except FileNotFoundError as exc:
            raise SignerError(f"Signing key file not found: {self.path}") from exc
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise SignerError(
                f"Signing key file {self.path} must not be accessible by group or "
                "others; run: chmod 600 <file>"
            )
        key = serialization.load_pem_private_key(self.path.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise SignerError("Signing key must be an EC P-256 private key.")
        self._key = key
        self._public_key = key.public_key()
        self.public_jwk = public_jwk(self._public_key)
        self.kid = jwk_thumbprint(self.public_jwk)

    def sign(self, signing_input: bytes) -> bytes:
        raw = der_to_raw(self._key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        if not verify_es256(self._public_key, signing_input, raw):
            raise SignerError("Self-check failed: signature does not verify.")
        return raw


class InMemoryKeySigner:
    """Signs with a P-256 key object held in memory.

    Only for tests and the published test vectors, whose keys are public test
    material. Real issuance always goes through `get_active_signer()`.
    """

    algorithm = ES256

    def __init__(self, key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(key.curve, ec.SECP256R1):
            raise SignerError("Signing key must be an EC P-256 private key.")
        self._key = key
        self.public_jwk = public_jwk(key.public_key())
        self.kid = jwk_thumbprint(self.public_jwk)

    def sign(self, signing_input: bytes) -> bytes:
        raw = der_to_raw(self._key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        if not verify_es256(self._key.public_key(), signing_input, raw):
            raise SignerError("Self-check failed: signature does not verify.")
        return raw


def local_key_path(key_ref: str) -> Path:
    """Resolves a local key reference, which must be a bare file name."""
    if not key_ref or Path(key_ref).name != key_ref or key_ref in {".", ".."}:
        raise SignerError("A local key_ref must be a file name, not a path.")
    return Path(settings.LOCAL_SIGNING_KEY_DIR) / key_ref


def signer_for(key: IssuerSigningKey) -> Signer:
    """Builds the signer for a stored key and checks it matches the row."""
    if key.backend == IssuerSigningKey.Backend.LOCAL:
        signer = LocalFileSigner(local_key_path(key.key_ref))
    elif key.backend == IssuerSigningKey.Backend.KMS:
        raise NotImplementedError("The AWS KMS signer arrives in milestone M7.")
    else:
        raise SignerError(f"Unknown signing backend: {key.backend}")
    if signer.kid != key.kid:
        raise SignerError(
            f"Key file for {key.kid} holds a different key ({signer.kid})."
        )
    return signer


def get_active_signer() -> Signer:
    """Returns the signer for the single active issuer key."""
    try:
        key = IssuerSigningKey.objects.get(state=IssuerSigningKey.State.ACTIVE)
    except IssuerSigningKey.DoesNotExist as exc:
        raise ImproperlyConfigured(
            "No active issuer signing key; see backend/README.md."
        ) from exc
    return signer_for(key)
