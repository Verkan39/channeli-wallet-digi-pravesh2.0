from django.apps import AppConfig


class IssuanceConfig(AppConfig):
    """Eligibility, claim mapping, and SD-JWT credential building."""

    name = "issuer.issuance"
    label = "issuance"
    verbose_name = "Credential issuance"
