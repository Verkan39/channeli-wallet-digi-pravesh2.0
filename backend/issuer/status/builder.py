"""Building, signing, and publishing Token Status Lists.

The token follows the profile in credential-and-presentation-format.md:

    header  {"alg": "ES256", "kid": <issuer key>, "typ": "statuslist+jwt"}
    payload {"iss", "sub": <list URI>, "iat", "ttl",
             "status_list": {"bits": 1, "lst": <Base64URL zlib bitstring>}}

with no `exp`. Bit i lives in byte i // 8 at position i % 8 counted from the
least significant bit; 1 means revoked. Only revoked credentials that still
hold their slot set a bit, so a released (reused) slot is always 0.
"""

from __future__ import annotations

import hashlib
import logging
import zlib
from datetime import UTC, datetime

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from issuer.jose import JoseError, b64url_decode, b64url_encode, encode_jws, verify_jws
from issuer.signing.models import IssuerSigningKey
from issuer.signing.signers import Signer, get_active_signer

from .models import StatusList

logger = logging.getLogger(__name__)

STATUS_LIST_JWT_TYPE = "statuslist+jwt"


class StatusListPublishError(RuntimeError):
    """The list could not be signed; the previous version stays in service."""


def build_bitstring(size: int, revoked_indexes: list[int]) -> bytes:
    if size % 8:
        raise ValueError("Status List size must be a multiple of 8.")
    bits = bytearray(size // 8)
    for index in revoked_indexes:
        if not 0 <= index < size:
            raise ValueError(f"Index {index} is outside the list.")
        bits[index // 8] |= 1 << (index % 8)
    return bytes(bits)


def sign_status_list(
    *,
    uri: str,
    size: int,
    revoked_indexes: list[int],
    signer: Signer,
    issuer: str,
    issued_at: datetime,
    ttl_seconds: int,
) -> str:
    """Builds, compresses, signs, and self-checks one Status List token."""
    bitstring = build_bitstring(size, revoked_indexes)
    payload = {
        "iss": issuer,
        "sub": uri,
        "iat": int(issued_at.timestamp()),
        "ttl": ttl_seconds,
        "status_list": {"bits": 1, "lst": b64url_encode(zlib.compress(bitstring, 9))},
    }
    header = {"alg": "ES256", "kid": signer.kid, "typ": STATUS_LIST_JWT_TYPE}
    token = encode_jws(header, payload, signer)
    _self_check(token, signer, bitstring, revoked_indexes)
    return token


def _self_check(
    token: str, signer: Signer, expected: bytes, revoked_indexes: list[int]
) -> None:
    try:
        _, payload = verify_jws(
            token, signer.public_jwk, expected_typ=STATUS_LIST_JWT_TYPE
        )
        decoded = zlib.decompress(b64url_decode(payload["status_list"]["lst"]))
    except (JoseError, zlib.error, KeyError) as exc:
        raise StatusListPublishError(f"Self-check failed: {exc}") from exc
    set_bits = sum(bin(byte).count("1") for byte in decoded)
    if decoded != expected or set_bits != len(set(revoked_indexes)):
        raise StatusListPublishError("Self-check failed: bitstring mismatch.")


def revoked_held_indexes(status_list: StatusList) -> list[int]:
    return sorted(
        status_list.credentials.filter(
            slot_released=False, revocation__isnull=False
        ).values_list("status_list_index", flat=True)
    )


def publish_status_list(status_list_id: int) -> StatusList:
    """Signs the list's current state as a new version and stores it.

    Raises StatusListPublishError (or the signer's error) without touching
    the previously published version.
    """
    now = timezone.now().astimezone(UTC).replace(microsecond=0)
    with transaction.atomic():
        status_list = StatusList.objects.select_for_update().get(pk=status_list_id)
        indexes = revoked_held_indexes(status_list)
        try:
            signer = get_active_signer()
        except Exception as exc:  # noqa: BLE001 - no key or unusable key
            raise StatusListPublishError(f"No usable signing key: {exc}") from exc
        token = sign_status_list(
            uri=status_list.uri,
            size=status_list.size,
            revoked_indexes=indexes,
            signer=signer,
            issuer=settings.ISSUER_ID,
            issued_at=now,
            ttl_seconds=settings.STATUS_LIST_TTL_SECONDS,
        )
        status_list.version += 1
        status_list.token = token
        status_list.token_digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        status_list.issued_at = now
        status_list.ttl_seconds = settings.STATUS_LIST_TTL_SECONDS
        status_list.issuer_key = IssuerSigningKey.objects.get(kid=signer.kid)
        status_list.revoked_count = len(indexes)
        status_list.save()
    logger.info(
        "Published %s version %d (%d revoked, signed by %s).",
        status_list.uri,
        status_list.version,
        status_list.revoked_count,
        signer.kid,
    )
    return status_list
