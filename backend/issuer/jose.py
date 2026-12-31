"""Compact JWS (ES256), JWK, and Base64URL helpers for the issuer.

This is the Python counterpart of the Dart `credential_core` package and must
follow the same rules: unpadded canonical Base64URL, ES256 only, 64-byte
`R || S` signatures, and RFC 7638 thumbprints. All cryptography is done by the
`cryptography` library; this module only assembles and checks JOSE structures.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

ES256 = "ES256"
_COORDINATE_BYTES = 32
_SIGNATURE_BYTES = 64
_BASE64URL = re.compile(r"^[A-Za-z0-9_-]+$")


class JoseError(ValueError):
    """Raised for any malformed, unsupported, or unverifiable JOSE input."""


class JwsSigner(Protocol):
    """Produces raw 64-byte ES256 signatures over a JWS signing input."""

    algorithm: str

    def sign(self, signing_input: bytes) -> bytes: ...


# Base64URL ---------------------------------------------------------------


def b64url_encode(data: bytes) -> str:
    """Encodes bytes as unpadded Base64URL."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decodes unpadded, canonical Base64URL; anything else is rejected."""
    if not isinstance(value, str) or not _BASE64URL.match(value) or len(value) % 4 == 1:
        raise JoseError("Not unpadded Base64URL.")
    try:
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise JoseError("Not unpadded Base64URL.") from exc
    if b64url_encode(data) != value:
        raise JoseError("Not canonical Base64URL.")
    return data


# JWK ---------------------------------------------------------------------


def public_jwk(key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    """Returns the public P-256 JWK members `kty`, `crv`, `x`, `y`."""
    if not isinstance(key.curve, ec.SECP256R1):
        raise JoseError("Only P-256 keys are supported.")
    numbers = key.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(numbers.x.to_bytes(_COORDINATE_BYTES, "big")),
        "y": b64url_encode(numbers.y.to_bytes(_COORDINATE_BYTES, "big")),
    }


def _coordinates(jwk: Mapping[str, Any]) -> tuple[str, str]:
    if "d" in jwk:
        raise JoseError("Private key material is not accepted.")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise JoseError("Only EC P-256 keys are supported.")
    coords = []
    for name in ("x", "y"):
        value = jwk.get(name)
        if not isinstance(value, str) or len(b64url_decode(value)) != _COORDINATE_BYTES:
            raise JoseError(f"JWK {name} must encode exactly 32 bytes.")
        coords.append(value)
    return coords[0], coords[1]


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 SHA-256 thumbprint of a public P-256 JWK (unpadded Base64URL)."""
    x, y = _coordinates(jwk)
    canonical = f'{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}'
    return b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


def public_key_from_jwk(jwk: Mapping[str, Any]) -> ec.EllipticCurvePublicKey:
    """Builds a P-256 public key; `cryptography` rejects points off the curve."""
    x, y = _coordinates(jwk)
    try:
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(b64url_decode(x), "big"),
            int.from_bytes(b64url_decode(y), "big"),
            ec.SECP256R1(),
        ).public_key()
    except ValueError as exc:
        raise JoseError("JWK is not a valid P-256 point.") from exc


# Signatures --------------------------------------------------------------


def der_to_raw(der_signature: bytes) -> bytes:
    """Converts an ASN.1 DER ECDSA signature (as KMS returns) to JWS `R || S`."""
    try:
        r, s = decode_dss_signature(der_signature)
    except ValueError as exc:
        raise JoseError("Not a DER ECDSA signature.") from exc
    return r.to_bytes(_COORDINATE_BYTES, "big") + s.to_bytes(_COORDINATE_BYTES, "big")


def raw_to_der(raw_signature: bytes) -> bytes:
    """Converts a 64-byte JWS `R || S` signature to ASN.1 DER."""
    if len(raw_signature) != _SIGNATURE_BYTES:
        raise JoseError("An ES256 signature must be 64 bytes.")
    r = int.from_bytes(raw_signature[:_COORDINATE_BYTES], "big")
    s = int.from_bytes(raw_signature[_COORDINATE_BYTES:], "big")
    return encode_dss_signature(r, s)


def verify_es256(
    public_key: ec.EllipticCurvePublicKey, signing_input: bytes, raw_signature: bytes
) -> bool:
    """Returns whether a raw ES256 signature over `signing_input` is valid."""
    try:
        public_key.verify(
            raw_to_der(raw_signature), signing_input, ec.ECDSA(hashes.SHA256())
        )
    except (InvalidSignature, JoseError):
        return False
    return True


# Compact JWS -------------------------------------------------------------


def _json_b64(value: Mapping[str, Any]) -> str:
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return b64url_encode(text.encode("utf-8"))


def encode_jws(
    header: Mapping[str, Any], payload: Mapping[str, Any], signer: JwsSigner
) -> str:
    """Signs `payload` as a compact ES256 JWS with the given protected header."""
    if signer.algorithm != ES256:
        raise JoseError("Only ES256 signers are supported.")
    protected = {**header, "alg": ES256}
    signing_input = f"{_json_b64(protected)}.{_json_b64(payload)}"
    signature = signer.sign(signing_input.encode("ascii"))
    if len(signature) != _SIGNATURE_BYTES:
        raise JoseError("Signer must return a 64-byte ES256 signature.")
    return f"{signing_input}.{b64url_encode(signature)}"


def _decode_json_object(segment: str, what: str) -> dict[str, Any]:
    try:
        value = json.loads(b64url_decode(segment).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JoseError(f"JWS {what} is not JSON.") from exc
    if not isinstance(value, dict):
        raise JoseError(f"JWS {what} must be a JSON object.")
    return value


def decode_unverified(compact: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parses a compact JWS header and payload without checking the signature.

    Only for choosing a key (for example by `kid`); never trust the result.
    """
    parts = compact.split(".") if isinstance(compact, str) else []
    if len(parts) != 3:
        raise JoseError("A compact JWS has exactly three parts.")
    return (
        _decode_json_object(parts[0], "header"),
        _decode_json_object(parts[1], "payload"),
    )


def verify_jws(
    compact: str,
    jwk: Mapping[str, Any],
    *,
    expected_typ: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verifies a compact ES256 JWS and returns its (header, payload).

    Raises `JoseError` unless the algorithm is ES256, the optional `typ`
    matches, the signature is 64 bytes, and it verifies under `jwk`.
    """
    header, payload = decode_unverified(compact)
    if header.get("alg") != ES256:
        raise JoseError("Unsupported JWS algorithm.")
    if expected_typ is not None and header.get("typ") != expected_typ:
        raise JoseError("Unexpected JWS typ.")
    head, body, signature_segment = compact.split(".")
    signature = b64url_decode(signature_segment)
    if len(signature) != _SIGNATURE_BYTES:
        raise JoseError("An ES256 signature must be 64 bytes.")
    signing_input = f"{head}.{body}".encode("ascii")
    if not verify_es256(public_key_from_jwk(jwk), signing_input, signature):
        raise JoseError("Invalid JWS signature.")
    return header, payload
