from django.db import models
from django.db.models import Q
from django.utils import timezone

from issuer.identity.models import Person


class HolderKeyEnrollment(models.Model):
    """A person's device key, enrolled with a proof of possession and, on
    Android, a key attestation chain (Wallet ERD `HolderKeyEnrollment`)."""

    class Platform(models.TextChoices):
        ANDROID = "android", "Android"
        IOS = "ios", "iOS"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        REVOKED = "revoked", "Revoked"

    class SecurityLevel(models.TextChoices):
        STRONGBOX = "strongbox", "StrongBox (dedicated secure chip)"
        TRUSTED_ENVIRONMENT = "trusted_environment", "Trusted execution environment"
        SOFTWARE = "software", "Software only"
        UNKNOWN = "unknown", "Not proven"

    person = models.ForeignKey(
        Person, on_delete=models.PROTECT, related_name="device_enrollments"
    )
    platform = models.CharField(max_length=16, choices=Platform.choices)
    public_jwk = models.JSONField(help_text="Public P-256 JWK: kty, crv, x, y.")
    key_thumbprint = models.CharField(
        max_length=43,
        unique=True,
        help_text="RFC 7638 thumbprint; a key can be enrolled only once, ever.",
    )
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE
    )
    registered_at = models.DateTimeField(default=timezone.now)
    last_seen_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(max_length=200, blank=True)
    replaced_by = models.ForeignKey(
        "self",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="replaced",
        help_text="The device that took over when the person moved their "
        "wallet to a new phone.",
    )

    attestation_verified = models.BooleanField(
        default=False,
        help_text="The attestation chain and its key facts checked out.",
    )
    attestation_security_level = models.CharField(
        max_length=32, choices=SecurityLevel.choices, default=SecurityLevel.UNKNOWN
    )
    attestation_details = models.JSONField(default=dict, blank=True)
    attestation_chain = models.JSONField(
        default=list, blank=True, help_text="Base64 DER certificates, leaf first."
    )

    class Meta:
        ordering = ["-registered_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["person"],
                condition=Q(status="active"),
                name="one_active_enrollment_per_person",
                violation_error_message="A person can have only one active device.",
            ),
        ]

    def __str__(self) -> str:
        return (
            f"{self.person} {self.platform} {self.key_thumbprint[:12]}… ({self.status})"
        )

    def revoke(self, reason: str) -> None:
        if self.status != self.Status.REVOKED:
            self.status = self.Status.REVOKED
            self.revoked_at = timezone.now()
            self.revoke_reason = reason[:200]
            self.save(update_fields=["status", "revoked_at", "revoke_reason"])
