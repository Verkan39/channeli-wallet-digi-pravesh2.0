from __future__ import annotations

import logging

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET, require_http_methods
from rest_framework import serializers, status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from issuer.api import bad_request, wallet_suspended
from issuer.datasource import channeli as channeli_source
from issuer.datasource.base import SourceUnavailable, get_data_source

from . import channeli
from .login import (
    LoginError,
    begin_login,
    complete_login,
    consume_login_code,
    remember_channeli_result,
    repeated_channeli_result,
    take_channeli_login,
)
from .models import Person, WalletSession
from .pkce import is_valid_challenge, verifier_matches
from .providers import get_auth_provider, seeded_login_allowed
from .sessions import create_session, revoke_session

logger = logging.getLogger(__name__)

_MAX_STATE_LENGTH = 512
# Channel i's authorisation code lives 60 seconds; the consent page can take
# longer to fill in, so the state itself may be a few minutes old.
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _error_page(request: HttpRequest, status_code: int, message: str) -> HttpResponse:
    return render(
        request,
        "identity/error.html",
        {"message": message},
        status=status_code,
    )


@require_GET
def wallet_start(request: HttpRequest) -> HttpResponse:
    """Begins wallet sign-in in the system browser."""
    redirect_uri = request.GET.get("redirect_uri", "")
    challenge = request.GET.get("code_challenge", "")
    method = request.GET.get("code_challenge_method", "")
    state = request.GET.get("state")

    # Never redirect to an unknown URI, even to report an error.
    if redirect_uri not in settings.WALLET_REDIRECT_URIS:
        return _error_page(
            request, 400, "This sign-in link did not come from the Channel i Wallet."
        )
    if method != "S256" or not is_valid_challenge(challenge):
        return _error_page(
            request, 400, "This sign-in link is missing a valid PKCE challenge."
        )
    if state is not None and (
        len(state) > _MAX_STATE_LENGTH or not state.isprintable()
    ):
        return _error_page(
            request, 400, "This sign-in link has an invalid state value."
        )
    try:
        provider = get_auth_provider()
    except ImproperlyConfigured:
        return _error_page(request, 403, "Sign-in is not available on this server.")

    begin_login(
        request, code_challenge=challenge, redirect_uri=redirect_uri, state=state
    )
    return provider.begin(request)


@require_http_methods(["GET", "POST"])
def seeded_login(request: HttpRequest) -> HttpResponse:
    """Development sign-in page: choose a seeded person."""
    if settings.AUTH_PROVIDER != "seeded" or not seeded_login_allowed():
        return _error_page(request, 403, "Seeded sign-in is disabled on this server.")
    source = get_data_source()
    people = source.list_subjects()

    if request.method == "POST":
        subject = request.POST.get("subject", "")
        if source.get_person(subject) is None:
            return render(
                request,
                "identity/seeded_login.html",
                {"people": people, "error": "Choose one of the listed people."},
                status=400,
            )
        try:
            return complete_login(request, subject)
        except LoginError:
            return _error_page(
                request, 400, "This sign-in has expired. Start again from the wallet."
            )

    if request.session.get("wallet_login") is None:
        return _error_page(request, 400, "Start sign-in from the Channel i Wallet app.")
    return render(request, "identity/seeded_login.html", {"people": people})


@require_GET
def channeli_callback(request: HttpRequest) -> HttpResponse:
    """Where Channel i sends the browser back after sign-in.

    Order matters: the state is checked (and spent) before the code is, and
    the code is exchanged only for a sign-in the wallet actually started.
    """
    if settings.AUTH_PROVIDER != "channeli":
        return _error_page(request, 404, "Channel i sign-in is not enabled here.")
    state = request.GET.get("state", "")
    pending = take_channeli_login(state)
    if pending is None:
        repeated = repeated_channeli_result(state)
        if repeated is not None:
            return repeated
        return _error_page(
            request,
            400,
            "This sign-in did not start here or has expired. Start again from "
            "the Channel i Wallet app.",
        )
    response = _finish_channeli_sign_in(request, pending)
    remember_channeli_result(state, response)
    return response


def _finish_channeli_sign_in(request: HttpRequest, pending: dict) -> HttpResponse:
    error = request.GET.get("error")
    if error == "access_denied":
        return _error_page(
            request,
            403,
            "You did not allow Channel i Wallet to read your Channel i details, "
            "so it cannot make your credentials. Sign in again from the app "
            "whenever you are ready.",
        )
    code = request.GET.get("code", "")
    if error or not code or len(code) > _MAX_STATE_LENGTH:
        return _error_page(request, 400, "Channel i did not complete the sign-in.")

    try:
        tokens = channeli.exchange_code(code)
        attributes = channeli_source.read_person(tokens.access_token)
    except channeli.GrantInvalid:
        return _error_page(
            request, 400, "This sign-in took too long. Start again from the wallet."
        )
    except (channeli.ChanneliUnavailable, SourceUnavailable) as exc:
        logger.warning("Channel i sign-in failed: %s", exc)
        return _error_page(
            request,
            503,
            "Channel i is not responding right now. Try again in a few minutes.",
        )

    person, _ = Person.objects.get_or_create(channel_i_subject=attributes.subject)
    if not person.is_suspended:  # a suspended person's grant is not kept
        channeli_source.save_sign_in(person, tokens, attributes)
    try:
        return complete_login(request, attributes.subject, pending)
    except LoginError:
        return _error_page(
            request, 400, "This sign-in has expired. Start again from the wallet."
        )


class _TokenRequest(serializers.Serializer):
    code = serializers.CharField(max_length=128)
    code_verifier = serializers.CharField(max_length=128)
    redirect_uri = serializers.CharField(max_length=512)


class TokenView(APIView):
    """Exchanges a one-time login code and PKCE verifier for a wallet session."""

    authentication_classes: list = []
    permission_classes = [AllowAny]
    throttle_scope = "auth_token"

    def post(self, request) -> Response:
        body = _TokenRequest(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data

        # The code is consumed first, so a wrong verifier also burns it.
        login = consume_login_code(data["code"])
        if (
            login is None
            or data["redirect_uri"] != login["redirect_uri"]
            or not verifier_matches(data["code_verifier"], login["code_challenge"])
        ):
            raise bad_request(
                "invalid_grant",
                "The sign-in code is invalid, expired, or already used.",
            )

        person = Person.objects.get(pk=login["person_id"])
        if person.is_suspended:  # suspended after the code was issued
            raise wallet_suspended()
        session, token = create_session(person)
        return Response(
            {
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": int(
                    (session.expires_at - session.created_at).total_seconds()
                ),
                "subject": person.channel_i_subject,
            },
            headers=_NO_STORE,
        )


class LogoutView(APIView):
    """Revokes the wallet session used for this request."""

    def post(self, request) -> Response:
        revoke_session(request.auth, WalletSession.RevokeReason.LOGOUT)
        if settings.AUTH_PROVIDER == "channeli":
            # Signing out also ends the Channel i grant this server holds.
            channeli_source.forget_grant(request.user.person)
        return Response(status=status.HTTP_204_NO_CONTENT)
