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


def hand_over_to_channeli(request: HttpRequest, state: str) -> None:
    """Keeps this browser's pending sign-in on the server under the Channel i
    `state`, for the callback. Browsers may not send their cookie back after
    the round trip through channeli.in (Chrome's private tabs do not), so the
    callback finds the sign-in by `state` alone: 256 random bits, single-use,
    10 minutes. Safe without the cookie: the code it leads to is useless
    without the PKCE verifier held by the app that started the sign-in."""
    pending = pending_login(request)
    request.session.pop(_SESSION_KEY, None)
    if pending is None:
        raise LoginError("No sign-in in progress.")
    remaining = _MAX_LOGIN_SECONDS - (time.time() - pending["started_at"])
    cache.set(_state_key(state), pending, timeout=max(1, int(remaining)))


_IN_PROGRESS = "in-progress"
_REPEAT_SECONDS = 120
_REPEAT_WAIT_SECONDS = 15


def take_channeli_login(state: str) -> dict | None:
    """The pending sign-in handed over under `state`, exactly once. The
    caller must then call `remember_channeli_result` with its response."""
    if not isinstance(state, str) or not state:
        return None
    key = _state_key(state)
    pending = cache.get(key)
    if pending is None or not cache.delete(key):
        return None
    if time.time() - pending["started_at"] > _MAX_LOGIN_SECONDS:
        return None
    cache.set(_result_key(state), _IN_PROGRESS, timeout=_REPEAT_SECONDS)
    return pending


def remember_channeli_result(state: str, response) -> None:
    """Keeps a finished sign-in's redirect back to the app for a short while,
    so a repeated callback (Channel i's Authorise submitted twice, or a
    reload) returns the same result instead of an error page covering it.
    The login code inside stays single-use, so repeating it grants nothing."""
    if isinstance(response, _AppRedirect):
        cache.set(_result_key(state), response["Location"], timeout=_REPEAT_SECONDS)
    else:
        cache.delete(_result_key(state))


def repeated_channeli_result(state: str) -> HttpResponseRedirect | None:
    """For a callback whose `state` was already taken: the first callback's
    redirect to the app, waiting briefly if that one is still finishing."""
    if not isinstance(state, str) or not state:
        return None
    deadline = time.monotonic() + _REPEAT_WAIT_SECONDS
    while True:
        result = cache.get(_result_key(state))
        if result != _IN_PROGRESS:
            break
        if time.monotonic() > deadline:
            return None
        time.sleep(0.2)
    if result is None:
        return None
    schemes = sorted({urlsplit(uri).scheme for uri in settings.WALLET_REDIRECT_URIS})
    response = _AppRedirect(result, schemes)
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response


def complete_login(
    request: HttpRequest, subject: str, pending: dict | None = None
) -> HttpResponseRedirect:
    """Finishes sign-in for an identified person and returns to the app.
    `pending` comes from `take_channeli_login`, else from this browser."""
    if pending is None:
        pending = pending_login(request)
        request.session.pop(_SESSION_KEY, None)
    if pending is None:
        raise LoginError("No sign-in in progress.")

    person, _ = Person.objects.get_or_create(channel_i_subject=subject)
    if person.is_suspended:
        # Back to the app with an error, so it can explain; no code is made.
        params = {"error": "wallet_suspended"}
        if pending["state"] is not None:
            params["state"] = pending["state"]
        return app_redirect(pending["redirect_uri"], params)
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


def _result_key(state: str) -> str:
    return "wallet:channeli-result:" + hashlib.sha256(state.encode("utf-8")).hexdigest()


def _state_key(state: str) -> str:
    return "wallet:channeli-state:" + hashlib.sha256(state.encode("utf-8")).hexdigest()


def _code_key(code: str) -> str:
    # Keyed by hash so a cache dump does not reveal usable codes.
    return "wallet:login:" + hashlib.sha256(code.encode("utf-8")).hexdigest()
