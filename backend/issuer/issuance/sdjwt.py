"""Builds issuer-signed SD-JWT credentials in the shared format.

Follows credential-and-presentation-format.md and matches the Dart
`credential_core` package byte for byte: header `{alg, kid, typ}`, payload
members in the order `iss, jti, iat, exp, cnf, status, _sd_alg, _sd`, compact
JSON, one salted disclosure per claim, and sorted `_sd` digests.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from issuer.jose import (
    JoseError,
    b64url_encode,
    encode_jws,
    jwk_thumbprint,
    public_key_from_jwk,
    verify_jws,
)
from issuer.signing.signers import Signer

from .claim_rules import validate_claim_value
from .claims import CredentialDraft

CREDENTIAL_JWT_TYPE = "ciw+sd-jwt"
SALT_BYTES = 16


class IssuanceError(ValueError):
    """The credential could not be built safely from the given inputs."""


@dataclass(frozen=True)
class Disclosure:
    salt: str
    claim: str
    value: object
    encoded: str
    digest: str


@dataclass(frozen=True)
class IssuedCredential:
    draft: CredentialDraft
    jti: str
    issued_at: datetime
    expires_at: datetime
    issuer_signed_jwt: str
    disclosures: tuple[Disclosure, ...]

    @property
    def compact(self) -> str:
        """What the wallet receives: `<issuer-signed JWT>~<d1>~...~<dN>~`."""
        return "".join(
            [self.issuer_signed_jwt, "~", *(f"{d.encoded}~" for d in self.disclosures)]
        )


def random_salt(_claim: str) -> str:
    return b64url_encode(secrets.token_bytes(SALT_BYTES))


def make_disclosure(salt: str, claim: str, value: object) -> Disclosure:
    text = json.dumps([salt, claim, value], separators=(",", ":"), ensure_ascii=False)
    encoded = b64url_encode(text.encode("utf-8"))
    digest = b64url_encode(hashlib.sha256(encoded.encode("ascii")).digest())
    return Disclosure(salt, claim, value, encoded, digest)


def build_credential(
    draft: CredentialDraft,
    *,
    holder_jwk: Mapping[str, object],
    status_list_uri: str,
    status_list_index: int,
    signer: Signer,
    issuer: str,
    lifetime: timedelta,
    issued_at: datetime | None = None,
    jti: str | None = None,
    salt_for: Callable[[str], str] = random_salt,
) -> IssuedCredential:
    """Builds, signs, and self-checks one SD-JWT credential.

    `issued_at`, `jti`, and `salt_for` are injectable only so tests and test
    vectors can be reproducible; real issuance leaves them at their defaults.
    """
    holder = _public_holder_jwk(holder_jwk)
    _check_status(status_list_uri, status_list_index)
    if not issuer:
        raise IssuanceError("Issuer identifier must not be empty.")
    if lifetime <= timedelta(0):
        raise IssuanceError("Credential lifetime must be positive.")

    disclosures = []
    for claim, value in draft.claims.items():
        validate_claim_value(draft.credential_type, claim, value)
        disclosures.append(make_disclosure(salt_for(claim), claim, value))

    iat = _whole_seconds(issued_at or datetime.now(UTC))
    exp = iat + lifetime
    jti = jti or str(uuid.uuid4())
    payload = {
        "iss": issuer,
        "jti": jti,
        "iat": int(iat.timestamp()),
        "exp": int(exp.timestamp()),
        "cnf": {"jwk": holder},
        "status": {"status_list": {"uri": status_list_uri, "idx": status_list_index}},
        "_sd_alg": "sha-256",
        # Sorted, so the order reveals nothing about which claim is which.
        "_sd": sorted(d.digest for d in disclosures),
    }
    header = {"alg": "ES256", "kid": signer.kid, "typ": CREDENTIAL_JWT_TYPE}
    issuer_signed_jwt = encode_jws(header, payload, signer)

    credential = IssuedCredential(
        draft=draft,
        jti=jti,
        issued_at=iat,
        expires_at=exp,
        issuer_signed_jwt=issuer_signed_jwt,
        disclosures=tuple(disclosures),
    )
    _self_check(credential, signer)
    return credential


def _public_holder_jwk(jwk: Mapping[str, object]) -> dict[str, str]:
    try:
        jwk_thumbprint(jwk)  # rejects private keys and non-P-256 keys
        public_key_from_jwk(jwk)  # rejects points off the curve
    except JoseError as exc:
        raise IssuanceError(f"Invalid holder key: {exc}") from exc
    # Only the public members go into cnf.jwk.
    return {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}


def _check_status(uri: str, index: int) -> None:
    parts = urlsplit(uri)
    if not (parts.scheme and parts.netloc):
        raise IssuanceError("Status List URI must be absolute.")
    if type(index) is not int or index < 0:
        raise IssuanceError("Status List index must be a non-negative integer.")


def _whole_seconds(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise IssuanceError("issued_at must be timezone-aware.")
    return value.astimezone(UTC).replace(microsecond=0)


def _self_check(credential: IssuedCredential, signer: Signer) -> None:
    """Re-verifies the signature and every disclosure before release."""
    try:
        _, payload = verify_jws(
            credential.issuer_signed_jwt,
            signer.public_jwk,
            expected_typ=CREDENTIAL_JWT_TYPE,
        )
    except JoseError as exc:
        raise IssuanceError(f"Self-check failed: {exc}") from exc
    rebuilt = {
        make_disclosure(d.salt, d.claim, d.value).digest for d in credential.disclosures
    }
    if rebuilt != set(payload["_sd"]) or len(rebuilt) != len(credential.disclosures):
        raise IssuanceError("Self-check failed: disclosure digests do not match.")
