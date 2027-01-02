"""Encryption at rest for Channel i tokens and the data read with them.

Fernet (AES-128-CBC with HMAC-SHA256) keyed by TOKEN_ENCRYPTION_KEY. The
setting takes a comma-separated list: the first key encrypts, every key can
decrypt, so a key can be rotated by putting the new one first and keeping the
old one until `rotate_channeli_encryption` has re-encrypted everything.

Losing the key is not a disaster: nothing already issued changes, syncs
answer "data unavailable" (so nothing is revoked), `/api/me` reports
`sign_in_required`, and signing in again stores fresh, readable data.
"""

from __future__ import annotations

import json

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


class DecryptionError(Exception):
    """Stored data could not be decrypted with any configured key."""


def _fernet() -> MultiFernet:
    keys = [k.strip() for k in settings.TOKEN_ENCRYPTION_KEY.split(",") if k.strip()]
    if not keys:
        raise ImproperlyConfigured(
            "TOKEN_ENCRYPTION_KEY must be set to store Channel i tokens."
        )
    try:
        return MultiFernet([Fernet(k) for k in keys])
    except ValueError as exc:
        raise ImproperlyConfigured(
            "TOKEN_ENCRYPTION_KEY must be Fernet keys (32 url-safe base64 bytes)."
        ) from exc


def encryption_configured() -> bool:
    try:
        _fernet()
    except ImproperlyConfigured:
        return False
    return True


def encrypt(data: bytes) -> bytes:
    return _fernet().encrypt(data)


def decrypt(token: bytes) -> bytes:
    try:
        return _fernet().decrypt(bytes(token))
    except InvalidToken as exc:
        raise DecryptionError("Stored data could not be decrypted.") from exc


def rotate(token: bytes) -> bytes:
    """Re-encrypts with the first (newest) key."""
    try:
        return _fernet().rotate(bytes(token))
    except InvalidToken as exc:
        raise DecryptionError("Stored data could not be decrypted.") from exc


def encrypt_text(value: str) -> bytes:
    return encrypt(value.encode("utf-8"))


def decrypt_text(token: bytes) -> str:
    return decrypt(token).decode("utf-8")


def encrypt_json(value: object) -> bytes:
    return encrypt(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def decrypt_json(token: bytes) -> object:
    return json.loads(decrypt(token))
