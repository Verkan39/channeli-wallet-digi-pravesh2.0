"""Wallet session tokens.

Tokens are 32 random bytes with a recognisable `ciw_s_` prefix (so secret
scanners can spot a leaked one). The server stores only their SHA-256: the
token has full entropy, so a plain hash is enough and a database leak reveals
no usable token.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from issuer.jose import b64url_encode

from .models import Person, WalletSession

TOKEN_PREFIX = "ciw_s_"  # noqa: S105 - a public prefix, not a secret


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(person: Person) -> tuple[WalletSession, str]:
    """Creates a session and returns it with the raw token (shown only once)."""
    token = TOKEN_PREFIX + b64url_encode(secrets.token_bytes(32))
    now = timezone.now()
    session = WalletSession.objects.create(
        person=person,
        token_hash=hash_token(token),
        created_at=now,
        expires_at=now + timedelta(days=settings.WALLET_SESSION_DAYS),
    )
    return session, token


def revoke_session(session: WalletSession, reason: str) -> None:
    if session.revoked_at is None:
        session.revoked_at = timezone.now()
        session.revoke_reason = reason
        session.save(update_fields=["revoked_at", "revoke_reason"])
