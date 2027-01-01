"""PKCE (RFC 7636) with the S256 method only."""

from __future__ import annotations

import hashlib
import hmac
import re

from issuer.jose import b64url_encode

# RFC 7636 section 4.1: 43-128 characters from the unreserved set.
_VERIFIER = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
# An S256 challenge is the Base64URL SHA-256 of the verifier: 43 characters.
_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def is_valid_challenge(challenge: object) -> bool:
    return isinstance(challenge, str) and bool(_CHALLENGE.match(challenge))


def is_valid_verifier(verifier: object) -> bool:
    return isinstance(verifier, str) and bool(_VERIFIER.match(verifier))


def s256(verifier: str) -> str:
    return b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())


def verifier_matches(verifier: str, challenge: str) -> bool:
    return is_valid_verifier(verifier) and hmac.compare_digest(
        s256(verifier), challenge
    )
