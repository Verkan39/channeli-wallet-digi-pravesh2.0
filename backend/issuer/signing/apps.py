from django.apps import AppConfig


class SigningConfig(AppConfig):
    """Issuer signing keys, signers, and the public JWKS."""

    name = "issuer.signing"
    label = "signing"
    verbose_name = "Issuer signing keys"
