"""Verification of the wallet's `enrol+jwt` proof of possession.

Header `{"typ": "enrol+jwt", "alg": "ES256", "jwk": <public P-256 key>}`,
payload `{"aud": <issuer id>, "nonce": <server challenge>, "iat": <seconds>}`,
signed by the key in the header. The Dart `EnrolmentProofBuilder` produces it.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime

from issuer.jose import (
    JoseError,
    decode_unverified,
    jwk_thumbprint,
    public_key_from_jwk,
    verify_jws,
)

ENROLMENT_PROOF_TYPE = "enrol+jwt"

_MESSAGES = {
    "malformed": "The enrolment proof is not a well-formed enrol+jwt.",
    "unsupported_algorithm": "The enrolment proof must use ES256.",
    "wrong_type": "The enrolment proof must have typ enrol+jwt.",
    "invalid_key": "The enrolment proof must carry a public P-256 key.",
    "bad_signature": "The enrolment proof is not signed by the key it carries.",
    "wrong_audience": "The enrolment proof is addressed to a different issuer.",
    "wrong_nonce": "The enrolment proof does not match the current challenge.",
    "stale_proof": "The enrolment proof is too old or dated in the future.",
}


class EnrolmentProofError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(_MESSAGES[code])
        self.code = code


@dataclass(frozen=True)
class VerifiedEnrolmentProof:
    public_jwk: dict[str, str]
    thumbprint: str


def verify_enrolment_proof(
    proof: str,
    *,
    audience: str,
    nonce: str | None,
    now: datetime,
    iat_skew_seconds: int,
) -> VerifiedEnrolmentProof:
    """Checks the proof and returns the enrolled public key, or raises
    EnrolmentProofError with a machine-readable code."""
    try:
        header, _ = decode_unverified(proof)
    except JoseError as exc:
        raise EnrolmentProofError("malformed") from exc
    if header.get("alg") != "ES256":
        raise EnrolmentProofError("unsupported_algorithm")
    if header.get("typ") != ENROLMENT_PROOF_TYPE:
        raise EnrolmentProofError("wrong_type")

    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or "d" in jwk:
        raise EnrolmentProofError("invalid_key")
    try:
        thumbprint = jwk_thumbprint(jwk)
        public_key_from_jwk(jwk)
    except JoseError as exc:
        raise EnrolmentProofError("invalid_key") from exc
    public_jwk = {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}

    try:
        _, claims = verify_jws(proof, public_jwk, expected_typ=ENROLMENT_PROOF_TYPE)
    except JoseError as exc:
        raise EnrolmentProofError("bad_signature") from exc

    aud, proof_nonce, iat = claims.get("aud"), claims.get("nonce"), claims.get("iat")
    if not isinstance(aud, str) or not isinstance(proof_nonce, str):
        raise EnrolmentProofError("malformed")
    if type(iat) is not int:
        raise EnrolmentProofError("malformed")
    if aud != audience:
        raise EnrolmentProofError("wrong_audience")
    if nonce is None or not hmac.compare_digest(proof_nonce, nonce):
        raise EnrolmentProofError("wrong_nonce")
    if abs(int(now.timestamp()) - iat) > iat_skew_seconds:
        raise EnrolmentProofError("stale_proof")
    return VerifiedEnrolmentProof(public_jwk=public_jwk, thumbprint=thumbprint)
