"""Client for Channel i's OAuth2 ("open auth", Omniport).

Endpoints, from https://omniport.readthedocs.io/en/latest/how_to/use_oauth2.html:

- browser consent:  GET  /oauth/authorise/  (client_id, response_type=code,
                          redirect_uri, state)
- token:            POST /open_auth/token/   (authorization_code or refresh_token)
- revoke:           POST /open_auth/revoke_token/
- user data:        GET  /open_auth/get_user_data/   (Bearer access token)

Facts the rest of the code relies on: an authorisation code lives 60 seconds
and works once; an access token lives 36000 seconds (10 hours); every refresh
returns a new refresh token (the old one stops working); PKCE is not
supported, so this server is a confidential client and keeps the secret.

Every failure is one of two kinds, because callers handle them differently:

- `GrantInvalid`: Channel i says this code or token is no longer valid. Only
  signing in again helps.
- `ChanneliUnavailable`: anything else (network, timeouts, 5xx, rate limits,
  a wrong client secret, an unexpected response). Nothing about the person
  changed; try again later.

Secrets and tokens never appear in exceptions or logs.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlencode, urljoin, urlsplit

from django.conf import settings

logger = logging.getLogger(__name__)

_MAX_JSON_BYTES = 1024 * 1024
_USER_AGENT = "ChanneliWalletIssuer/1.0"


class ChanneliError(Exception):
    pass


class GrantInvalid(ChanneliError):
    """The code or token was refused as invalid, expired, revoked or reused."""


class ChanneliUnavailable(ChanneliError):
    """Channel i could not be used right now; nothing was learned."""

    def __init__(self, reason: str, retry_after: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


@dataclass(frozen=True)
class TokenSet:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int
    scope: str = ""


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: a redirected token request could carry the
    client secret, or a bearer token, somewhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913
        return None


_opener = urllib.request.build_opener(_NoRedirects)


def _open(request: urllib.request.Request, timeout: float):
    """Single network entry point (replaced by a fake in tests)."""
    return _opener.open(request, timeout=timeout)  # noqa: S310 - https base URL from settings


def _base() -> str:
    return settings.CHANNELI_BASE_URL.rstrip("/")


def authorise_url(state: str) -> str:
    query = urlencode(
        {
            "client_id": settings.CHANNELI_CLIENT_ID,
            "response_type": "code",
            "redirect_uri": settings.CHANNELI_REDIRECT_URI,
            "state": state,
            # Ask for the password every time (OIDC prompt=login). Whether
            # Omniport honours it is for IMG to confirm; the app also opens
            # sign-in in a private tab, so Chrome's Channel i login is unused.
            "prompt": "login",
        }
    )
    return f"{_base()}/oauth/authorise/?{query}"


def exchange_code(code: str) -> TokenSet:
    return _token_request(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.CHANNELI_REDIRECT_URI,
        }
    )


def refresh(refresh_token: str) -> TokenSet:
    return _token_request(
        {"grant_type": "refresh_token", "refresh_token": refresh_token}
    )


def revoke(token: str, hint: str = "refresh_token") -> None:
    """Best effort: callers delete their copy whatever happens here."""
    status, _, _ = _send(
        "POST",
        "/open_auth/revoke_token/",
        form={**_client_auth(), "token": token, "token_type_hint": hint},
    )
    if status >= 300:
        raise ChanneliUnavailable(f"revoke_failed_{status}")


def user_data(access_token: str) -> dict:
    status, headers, body = _send(
        "GET",
        "/open_auth/get_user_data/",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    if status == 401:
        raise GrantInvalid("access_token_rejected")
    _raise_for_status(status, headers)
    data = _json(body)
    if not isinstance(data, dict):
        raise ChanneliUnavailable("user_data_not_an_object")
    return data


def display_picture(url: str, access_token: str) -> bytes | None:
    """Downloads the display picture, or None if the person has none.

    Only URLs on Channel i itself are fetched (the access token is sent along,
    and user data must never make this server fetch other hosts).
    """
    resolved = urljoin(_base() + "/", url)
    base, target = urlsplit(_base()), urlsplit(resolved)
    if (target.scheme, target.netloc) != (base.scheme, base.netloc):
        logger.warning("Ignored a display picture hosted outside Channel i.")
        return None
    status, headers, body = _send(
        "GET",
        resolved,
        headers={"Authorization": f"Bearer {access_token}"},
        limit=settings.CHANNELI_PHOTO_MAX_BYTES,
    )
    if status in (403, 404, 410):
        return None
    _raise_for_status(status, headers)
    if not headers.get("Content-Type", "").lower().startswith("image/"):
        raise ChanneliUnavailable("display_picture_not_an_image")
    return body


def _client_auth() -> dict:
    return {
        "client_id": settings.CHANNELI_CLIENT_ID,
        "client_secret": settings.CHANNELI_CLIENT_SECRET,
    }


def _token_request(form: dict) -> TokenSet:
    status, headers, body = _send(
        "POST", "/open_auth/token/", form={**_client_auth(), **form}
    )
    if status in (400, 401):
        error = _oauth_error(body)
        if error == "invalid_grant":
            raise GrantInvalid("invalid_grant")
        # invalid_client and friends: our configuration, not the person.
        logger.error("Channel i refused the token request: %s", error or status)
        raise ChanneliUnavailable(f"token_{error or status}")
    _raise_for_status(status, headers)
    data = _json(body)
    try:
        return TokenSet(
            access_token=_nonempty(data["access_token"]),
            refresh_token=_nonempty(data["refresh_token"]),
            expires_in=int(data.get("expires_in", 36000)),
            scope=str(data.get("scope", "")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ChanneliUnavailable("token_response_malformed") from exc


def _nonempty(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("empty token")
    return value


def _oauth_error(body: bytes) -> str | None:
    try:
        error = json.loads(body).get("error")
    except (ValueError, AttributeError):
        return None
    return error if isinstance(error, str) else None


def _raise_for_status(status: int, headers) -> None:
    if status == 429:
        raise ChanneliUnavailable("rate_limited", _retry_after(headers))
    if status >= 300:  # redirects are not followed, so they are failures too
        raise ChanneliUnavailable(f"http_{status}")


def _retry_after(headers) -> int | None:
    try:
        return max(0, int(headers.get("Retry-After", "")))
    except ValueError:
        return None


def _json(body: bytes) -> object:
    try:
        return json.loads(body)
    except ValueError as exc:
        raise ChanneliUnavailable("invalid_json") from exc


def _send(
    method: str,
    path_or_url: str,
    *,
    form: dict | None = None,
    headers: dict | None = None,
    limit: int = _MAX_JSON_BYTES,
) -> tuple[int, dict, bytes]:
    url = path_or_url if "://" in path_or_url else _base() + path_or_url
    data = urlencode(form).encode("ascii") if form is not None else None
    request = urllib.request.Request(url, data=data, method=method)  # noqa: S310
    request.add_header("User-Agent", _USER_AGENT)
    request.add_header("Accept", "application/json, image/*")
    if data is not None:
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    try:
        with _open(request, timeout=settings.CHANNELI_TIMEOUT_SECONDS) as response:
            return response.status, dict(response.headers), _read(response, limit)
    except urllib.error.HTTPError as exc:
        try:
            body = _read(exc, _MAX_JSON_BYTES)
        except ChanneliUnavailable:
            body = b""
        return exc.code, dict(exc.headers or {}), body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ChanneliUnavailable("network_error") from exc


def _read(response, limit: int) -> bytes:
    body = response.read(limit + 1)
    if len(body) > limit:
        raise ChanneliUnavailable("response_too_large")
    return body
