from django.apps import AppConfig


class DevicesConfig(AppConfig):
    """Holder device-key enrolment and Android key attestation."""

    name = "issuer.devices"
    label = "devices"
    verbose_name = "Wallet devices"

    def ready(self) -> None:
        from . import checks  # noqa: F401 - registers the start-up checks
