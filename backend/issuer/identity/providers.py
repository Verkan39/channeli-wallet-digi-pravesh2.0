"""Who identifies the person during wallet sign-in.

The provider is the only part of sign-in that changes between seeded data and
Channel i: the wallet always starts at `/auth/wallet/start` and always ends
with a one-time code exchanged at `/api/auth/token`.
"""

from __future__ import annotations

from typing import Protocol

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect


class AuthProvider(Protocol):
    def begin(self, request: HttpRequest) -> HttpResponse:
        """Starts identifying the person (after the sign-in was recorded)."""
        ...


class SeededAuthProvider:
    """Development sign-in: pick one of the seeded people."""

    def begin(self, request: HttpRequest) -> HttpResponse:
        return redirect("wallet-seeded-login")


def seeded_login_allowed() -> bool:
    return settings.DEBUG or settings.ENABLE_SEEDED_LOGIN


def get_auth_provider() -> AuthProvider:
    if settings.AUTH_PROVIDER == "seeded":
        if not seeded_login_allowed():
            raise ImproperlyConfigured(
                "Seeded sign-in is disabled; set ENABLE_SEEDED_LOGIN to allow it."
            )
        return SeededAuthProvider()
    if settings.AUTH_PROVIDER == "omniport":
        raise NotImplementedError("Omniport OAuth sign-in arrives later.")
    raise ImproperlyConfigured(f"Unknown AUTH_PROVIDER {settings.AUTH_PROVIDER!r}.")
