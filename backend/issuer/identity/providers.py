"""Who identifies the person during wallet sign-in.

The provider is the only part of sign-in that changes between seeded data and
Channel i: the wallet always starts at `/auth/wallet/start` and always ends
with a one-time code exchanged at `/api/auth/token`.
"""

from __future__ import annotations

import secrets
import time
from typing import Protocol

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect

from issuer.jose import b64url_encode

from . import channeli, token_crypto

CHANNELI_STATE_KEY = "channeli_oauth"


class AuthProvider(Protocol):
    def begin(self, request: HttpRequest) -> HttpResponse:
        """Starts identifying the person (after the sign-in was recorded)."""
        ...


class SeededAuthProvider:
    """Development sign-in: pick one of the seeded people."""

    def begin(self, request: HttpRequest) -> HttpResponse:
        return redirect("wallet-seeded-login")


class ChanneliAuthProvider:
    """Channel i OAuth: the browser goes to channeli.in and comes back to
    `/auth/channeli/callback` with a code. The `state` sent along is random,
    single-use and kept in this browser's session, so a callback that this
    browser did not start is refused."""

    def begin(self, request: HttpRequest) -> HttpResponse:
        state = b64url_encode(secrets.token_bytes(32))
        request.session[CHANNELI_STATE_KEY] = {
            "state": state,
            "started_at": int(time.time()),
        }
        response = redirect(channeli.authorise_url(state))
        response["Cache-Control"] = "no-store"
        response["Referrer-Policy"] = "no-referrer"
        return response


def channeli_problems() -> list[str]:
    """What is missing for Channel i sign-in (empty when it can work)."""
    problems = []
    if not settings.CHANNELI_CLIENT_ID or not settings.CHANNELI_CLIENT_SECRET:
        problems.append("CHANNELI_CLIENT_ID and CHANNELI_CLIENT_SECRET must be set.")
    if not token_crypto.encryption_configured():
        problems.append("TOKEN_ENCRYPTION_KEY must be set to a Fernet key.")
    if settings.DATA_SOURCE != "channeli":
        problems.append("AUTH_PROVIDER=channeli needs DATA_SOURCE=channeli.")
    if not settings.CHANNELI_BASE_URL.startswith("https://") and not settings.DEBUG:
        problems.append("CHANNELI_BASE_URL must use https.")
    return problems


def seeded_login_allowed() -> bool:
    return settings.DEBUG or settings.ENABLE_SEEDED_LOGIN


def get_auth_provider() -> AuthProvider:
    if settings.AUTH_PROVIDER == "seeded":
        if not seeded_login_allowed():
            raise ImproperlyConfigured(
                "Seeded sign-in is disabled; set ENABLE_SEEDED_LOGIN to allow it."
            )
        return SeededAuthProvider()
    if settings.AUTH_PROVIDER == "channeli":
        problems = channeli_problems()
        if problems:
            raise ImproperlyConfigured(" ".join(problems))
        return ChanneliAuthProvider()
    raise ImproperlyConfigured(f"Unknown AUTH_PROVIDER {settings.AUTH_PROVIDER!r}.")
