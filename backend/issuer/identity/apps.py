from django.apps import AppConfig


class IdentityConfig(AppConfig):
    """Wallet users, sign-in, and wallet sessions."""

    name = "issuer.identity"
    label = "identity"
    verbose_name = "Wallet identity"

    def ready(self) -> None:
        from . import checks  # noqa: F401 - registers the start-up checks
