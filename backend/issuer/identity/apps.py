from django.apps import AppConfig


class IdentityConfig(AppConfig):
    """Wallet users, sign-in, and wallet sessions."""

    name = "issuer.identity"
    label = "identity"
    verbose_name = "Wallet identity"
