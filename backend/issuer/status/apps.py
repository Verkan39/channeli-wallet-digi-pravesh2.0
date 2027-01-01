from django.apps import AppConfig


class StatusConfig(AppConfig):
    """Token Status Lists: slot allocation now, signing and publishing in M5."""

    name = "issuer.status"
    label = "status"
    verbose_name = "Status lists"
