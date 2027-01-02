from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from django.utils import timezone
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import BasePermission

from .models import Person, WalletSession
from .sessions import TOKEN_PREFIX, hash_token

_LAST_SEEN_WRITE_INTERVAL = timedelta(minutes=1)


_ENDED_DETAIL = {
    "device_replaced": "Your wallet was moved to another phone. If this wasn't "
    "you, change your Channel i password and contact the admin.",
    "device_revoked": "This phone was removed from your wallet.",
    "logout": "You signed out.",
    "expired": "Your session expired. Sign in again.",
    "suspended": "Your wallet is suspended. Contact the Channel i Wallet admin.",
}


class SessionEnded(AuthenticationFailed):
    """A real session that was revoked or has expired. Unlike an unknown
    token, it says why, so the wallet can explain what happened."""

    def __init__(self, reason: str, ended_at) -> None:
        super().__init__(
            _ENDED_DETAIL.get(reason, "This session has ended. Sign in again."),
            code="session_ended",
        )
        self.error_code = "session_ended"
        self.extra = {"reason": reason, "ended_at": ended_at.isoformat()}


@dataclass(frozen=True)
class WalletPrincipal:
    """The signed-in wallet user, set as `request.user` on wallet API calls."""

    person: Person
    session: WalletSession

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def pk(self) -> int:
        # Used by DRF throttling to rate-limit per person.
        return self.person.pk


class WalletSessionAuthentication(BaseAuthentication):
    """`Authorization: Bearer ciw_s_...` with an active wallet session."""

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if not parts or parts[0].lower() != b"bearer":
            return None
        if len(parts) != 2:
            raise AuthenticationFailed("Malformed Authorization header.")
        try:
            token = parts[1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise AuthenticationFailed("Malformed Authorization header.") from exc
        if not token.startswith(TOKEN_PREFIX):
            raise AuthenticationFailed("Invalid or expired session.")

        session = (
            WalletSession.objects.select_related("person")
            .filter(token_hash=hash_token(token))
            .first()
        )
        now = timezone.now()
        if session is None:
            raise AuthenticationFailed("Invalid or expired session.")
        if session.revoked_at is not None:
            raise SessionEnded(session.revoke_reason or "revoked", session.revoked_at)
        if not session.is_active(now):
            raise SessionEnded("expired", session.expires_at)
        if (
            session.last_seen_at is None
            or now - session.last_seen_at > _LAST_SEEN_WRITE_INTERVAL
        ):
            WalletSession.objects.filter(pk=session.pk).update(last_seen_at=now)
        return WalletPrincipal(person=session.person, session=session), session

    def authenticate_header(self, request) -> str:
        # Makes DRF answer 401 (not 403) when credentials are missing.
        return 'Bearer realm="wallet"'


class IsWallet(BasePermission):
    """Allows only requests authenticated with a wallet session."""

    def has_permission(self, request, view) -> bool:
        return isinstance(request.user, WalletPrincipal)
