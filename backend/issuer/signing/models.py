from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q

from issuer.jose import JoseError, jwk_thumbprint

_PUBLIC_JWK_MEMBERS = {"kty", "crv", "x", "y"}


class IssuerSigningKey(models.Model):
    """An issuer signing key and its publication lifecycle.

    Only public material is stored. The private key stays in a local key file
    (development) or AWS KMS (production); `key_ref` says where.
    """

    class Backend(models.TextChoices):
        LOCAL = "local", "Local key file (development)"
        KMS = "kms", "AWS KMS"

    class State(models.TextChoices):
        # Published in JWKS so verifiers can sync it before it signs anything.
        STAGED = "staged", "Staged"
        # The single key used for new signatures.
        ACTIVE = "active", "Active"
        # No longer signs; stays published until its credentials expire.
        RETIRING = "retiring", "Retiring"
        # Unpublished after its last credential expired.
        RETIRED = "retired", "Retired"
        # Unpublished immediately after a suspected compromise.
        COMPROMISED = "compromised", "Compromised"

    PUBLISHED_STATES = (State.STAGED, State.ACTIVE, State.RETIRING)

    kid = models.CharField(
        primary_key=True,
        max_length=43,
        help_text="RFC 7638 thumbprint of the public key.",
    )
    backend = models.CharField(max_length=16, choices=Backend.choices)
    key_ref = models.CharField(
        max_length=512,
        help_text="Key file name in LOCAL_SIGNING_KEY_DIR, or the KMS key ARN.",
    )
    public_jwk = models.JSONField(help_text="Public members only: kty, crv, x, y.")
    state = models.CharField(max_length=16, choices=State.choices, default=State.STAGED)
    created_at = models.DateTimeField(auto_now_add=True)
    activated_at = models.DateTimeField(null=True, blank=True)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["state"],
                condition=Q(state="active"),
                name="signing_key_single_active",
                violation_error_message="Only one signing key can be active.",
            ),
        ]
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.kid} ({self.state})"

    def save(self, *args, **kwargs) -> None:
        # Key rows are security-critical: validate on every save, not only in
        # forms, so no code path can store a mismatched kid.
        self.clean()
        super().save(*args, **kwargs)

    def clean(self) -> None:
        if not isinstance(self.public_jwk, dict) or (
            set(self.public_jwk) != _PUBLIC_JWK_MEMBERS
        ):
            raise ValidationError(
                {"public_jwk": "Must contain exactly kty, crv, x, and y."}
            )
        try:
            thumbprint = jwk_thumbprint(self.public_jwk)
        except JoseError as exc:
            raise ValidationError({"public_jwk": str(exc)}) from exc
        if self.kid != thumbprint:
            raise ValidationError({"kid": "Must equal the public key thumbprint."})

    def published_jwk(self) -> dict[str, str]:
        """The JWKS entry for this key."""
        return {**self.public_jwk, "kid": self.kid, "alg": "ES256", "use": "sig"}
