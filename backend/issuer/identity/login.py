"""The browser half of wallet sign-in and its one-time login codes.

1. `/auth/wallet/start` records the wallet's PKCE challenge, redirect URI, and
   state in the browser's Django session (`begin_login`).
2. The auth provider identifies the person and calls `complete_login`.
3. `complete_login` stores a single-use login code in the cache (keyed by its
   hash) and redirects back to the app with it.
4. The app exchanges the code at `/api/auth/token` (`consume_login_code`).
"""

from __future__ import annotations

import hashlib
import secrets
import time
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponseRedirect

from issuer.jose import b64url_encode

from .models import Person

_SESSION_KEY = "wallet_login"
_MAX_LOGIN_SECONDS = 10 * 60
_CODE_PREFIX = "ciw_c_"


class LoginError(Exception):
    """The browser has no valid sign-in in progress."""


def begin_login(
    request: HttpRequest, *, code_challenge: str, redirect_uri: str, state: str | None
) -> None:
    request.session[_SESSION_KEY] = {
        "code_challenge": code_challenge,
        "redirect_uri": redirect_uri,
        "state": state,
        "started_at": int(time.time()),
    }


def pending_login(request: HttpRequest) -> dict | None:
    pending = request.session.get(_SESSION_KEY)
    if not pending or time.time() - pending["started_at"] > _MAX_LOGIN_SECONDS:
        return None
    return pending


def complete_login(request: HttpRequest, subject: str) -> HttpResponseRedirect:
    """Finishes sign-in for an identified person and returns to the app."""
    pending = pending_login(request)
    request.session.pop(_SESSION_KEY, None)
    if pending is None:
        raise LoginError("No sign-in in progress.")

    person, _ = Person.objects.get_or_create(channel_i_subject=subject)
    code = _CODE_PREFIX + b64url_encode(secrets.token_bytes(32))
    cache.set(
        _code_key(code),
        {
            "person_id": person.pk,
            "code_challenge": pending["code_challenge"],
            "redirect_uri": pending["redirect_uri"],
        },
        timeout=settings.LOGIN_CODE_TTL_SECONDS,
    )
    params = {"code": code}
    if pending["state"] is not None:
        params["state"] = pending["state"]
    return app_redirect(pending["redirect_uri"], params)


def consume_login_code(code: str) -> dict | None:
    """Returns the code's sign-in data exactly once, or None.

    Only the request whose delete actually removes the entry may use it, so two
    concurrent exchanges of the same code cannot both succeed.
    """
    if not isinstance(code, str) or not code.startswith(_CODE_PREFIX):
        return None
    key = _code_key(code)
    data = cache.get(key)
    if data is None or not cache.delete(key):
        return None
    return data


class _AppRedirect(HttpResponseRedirect):
    def __init__(self, url: str, allowed_schemes: list[str]) -> None:
        self.allowed_schemes = allowed_schemes
        super().__init__(url)


def app_redirect(redirect_uri: str, params: dict) -> HttpResponseRedirect:
    """Redirects to an allow-listed app URI such as `ciwallet://auth/callback`."""
    if redirect_uri not in settings.WALLET_REDIRECT_URIS:
        raise LoginError("Redirect URI is not allowed.")
    separator = "&" if urlsplit(redirect_uri).query else "?"
    schemes = sorted({urlsplit(uri).scheme for uri in settings.WALLET_REDIRECT_URIS})
    response = _AppRedirect(f"{redirect_uri}{separator}{urlencode(params)}", schemes)
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response


def _code_key(code: str) -> str:
    # Keyed by hash so a cache dump does not reveal usable codes.
    return "wallet:login:" + hashlib.sha256(code.encode("utf-8")).hexdigest()
