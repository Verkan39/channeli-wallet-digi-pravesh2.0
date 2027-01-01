"""Single-use enrolment challenges, bound to the wallet session that asked.

The same nonce is used twice by the wallet: inside the signed `enrol+jwt`, and
(as its ASCII bytes) as the Android Keystore attestation challenge, which ties
the attestation certificate to this particular enrolment.
"""

from __future__ import annotations

import secrets

from django.conf import settings
from django.core.cache import cache

from issuer.identity.models import WalletSession
from issuer.jose import b64url_encode


def _key(session: WalletSession) -> str:
    return f"devices:challenge:{session.pk}"


def issue_challenge(session: WalletSession) -> str:
    """Returns a fresh nonce; any earlier unused one for the session is replaced."""
    nonce = b64url_encode(secrets.token_bytes(32))
    cache.set(_key(session), nonce, timeout=settings.ENROLMENT_CHALLENGE_TTL_SECONDS)
    return nonce


def consume_challenge(session: WalletSession) -> str | None:
    """Returns the session's current nonce once and removes it, or None."""
    key = _key(session)
    nonce = cache.get(key)
    if nonce is None or not cache.delete(key):
        return None
    return nonce
