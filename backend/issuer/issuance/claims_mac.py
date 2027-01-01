"""Detects a change in a person's credential data without storing the data.

The MAC is an HMAC-SHA256, under CLAIMS_MAC_KEY, of the slot and its claims in
canonical JSON. Without the key, the stored MAC cannot be used to test guesses
of someone's claim values.
"""

from __future__ import annotations

import hashlib
import hmac
import json

from django.conf import settings

from .claims import CredentialDraft


def _key() -> bytes:
    if settings.CLAIMS_MAC_KEY:
        return settings.CLAIMS_MAC_KEY.encode("utf-8")
    # Derived, not reused directly, so the MAC never exposes SECRET_KEY use.
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"), b"ciw-claims-mac", hashlib.sha256
    ).digest()


def claims_mac(draft: CredentialDraft) -> str:
    canonical = json.dumps(
        {"slot": draft.slot, "claims": draft.claims},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.new(_key(), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
