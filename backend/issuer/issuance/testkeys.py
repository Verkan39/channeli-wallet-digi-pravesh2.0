"""Access to the published test-vector keys (public test material only)."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings

from issuer.jose import b64url_decode, public_jwk
from issuer.signing.signers import InMemoryKeySigner


def vectors_dir() -> Path:
    return Path(settings.REPO_ROOT) / "test-vectors"


def read_vector_json(relative: str):
    return json.loads((vectors_dir() / relative).read_text())


def vector_issuer_signer() -> InMemoryKeySigner:
    """The RFC 7515 A.3 test issuer key from test-vectors/keys."""
    jwk = read_vector_json("keys/issuer_test_private_jwk.json")
    key = ec.derive_private_key(
        int.from_bytes(b64url_decode(jwk["d"]), "big"), ec.SECP256R1()
    )
    if public_jwk(key.public_key()) != {k: jwk[k] for k in ("kty", "crv", "x", "y")}:
        raise ValueError("Test issuer private key does not match its public key.")
    signer = InMemoryKeySigner(key)
    if signer.kid != jwk["kid"]:
        raise ValueError("Test issuer kid is not its thumbprint.")
    return signer


def vector_device_public_jwk() -> dict[str, str]:
    return read_vector_json("keys/device_public_jwk.json")
