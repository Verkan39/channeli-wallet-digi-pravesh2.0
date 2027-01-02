from datetime import timedelta

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone

from .claim_rules import CredentialType


class Credential(models.Model):
    """Metadata of an issued credential (Wallet ERD `Credential`).

    Claim values are never stored: `claims_mac` is a keyed hash of them, which
    is enough to notice that a person's data changed. The signed SD-JWT itself
    exists only on the wallet.
    """

    jti = models.CharField(max_length=36, unique=True)
    person = models.ForeignKey(
        "identity.Person", on_delete=models.PROTECT, related_name="credentials"
    )
    enrollment = models.ForeignKey(
        "devices.HolderKeyEnrollment",
        on_delete=models.PROTECT,
        related_name="credentials",
        help_text="The device key this credential is bound to.",
    )
    slot = models.CharField(
        max_length=64,
        help_text="Which of the person's credentials this is: student, "
        "residence, or facultyStaff:<role>.",
    )
    credential_type = models.CharField(
        max_length=16, choices=[(t.value, t.value) for t in CredentialType]
    )
    issuer_key = models.ForeignKey(
        "signing.IssuerSigningKey",
        on_delete=models.PROTECT,
        db_column="issuer_kid",
        related_name="credentials",
    )
    issued_at = models.DateTimeField()
    expires_at = models.DateTimeField()
    status_list = models.ForeignKey(
        "status.StatusList", on_delete=models.PROTECT, related_name="credentials"
    )
    status_list_index = models.PositiveIntegerField()
    slot_released = models.BooleanField(
        default=False,
        help_text="True once the credential is long expired and its Status "
        "List slot may be reused.",
    )
    claims_mac = models.CharField(max_length=64)

    class Meta:
        ordering = ["-issued_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["status_list", "status_list_index"],
                condition=Q(slot_released=False),
                name="status_slot_held_once",
                violation_error_message="This Status List slot is already held.",
            ),
        ]
        indexes = [
            models.Index(fields=["person", "slot"]),
            models.Index(fields=["expires_at"]),
        ]

    def __str__(self) -> str:
        return f"{self.slot} {self.jti}"

    @property
    def is_revoked(self) -> bool:
        return hasattr(self, "revocation")

    def display_status(self, now=None) -> str:
        """valid, expiring_soon, expired, or revoked (as the wallet shows it)."""
        now = now or timezone.now()
        if self.is_revoked:
            return "revoked"
        if self.expires_at <= now:
            return "expired"
        if self.expires_at - now <= timedelta(days=settings.CREDENTIAL_RENEWAL_DAYS):
            return "expiring_soon"
        return "valid"


class CredentialRevocation(models.Model):
    """Present only for revoked credentials (Wallet ERD `CredentialRevocation`).

    The Status List sets a revoked credential's bit to 1 until its slot is
    released a week after it expires.
    """

    class Reason(models.TextChoices):
        ADMIN = "admin", "Revoked by an admin"
        DATA_CHANGED = "data_changed", "The person's data changed"
        NO_LONGER_ELIGIBLE = "no_longer_eligible", "No longer eligible"
        DEVICE_REVOKED = "device_revoked", "The device was revoked"
        DEVICE_REPLACED = "device_replaced", "The wallet moved to another phone"
        SUSPENDED = "suspended", "The wallet was suspended by an admin"

    credential = models.OneToOneField(
        Credential,
        on_delete=models.CASCADE,
        primary_key=True,
        related_name="revocation",
    )
    revoked_at = models.DateTimeField(default=timezone.now)
    reason = models.CharField(max_length=32, choices=Reason.choices)
    revoked_by = models.CharField(max_length=150, default="system")

    def __str__(self) -> str:
        return f"{self.credential} revoked ({self.reason})"
