from django.db import models
from django.utils import timezone


class Person(models.Model):
    """A person who has signed in to Channel i Wallet (Wallet ERD `Person`)."""

    channel_i_subject = models.CharField(
        max_length=128,
        unique=True,
        help_text="Stable Channel i account identifier (the sign-in subject).",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "wallet person"

    def __str__(self) -> str:
        return self.channel_i_subject


class WalletSession(models.Model):
    """A wallet API session. Only the SHA-256 of the bearer token is stored.

    A session belongs to one phone: `enrollment` is set when the phone using
    this session enrols (or re-links) its device key, and credential sync
    always works with that device, never with "the person's device".
    """

    class RevokeReason(models.TextChoices):
        LOGOUT = "logout", "Signed out"
        ADMIN = "admin", "Revoked by an admin"
        DEVICE_REPLACED = "device_replaced", "The wallet moved to another phone"
        DEVICE_REVOKED = "device_revoked", "The device was revoked"
        NOT_ELIGIBLE = "not_eligible", "No longer eligible for any credential"

    person = models.ForeignKey(
        Person, on_delete=models.CASCADE, related_name="wallet_sessions"
    )
    enrollment = models.ForeignKey(
        "devices.HolderKeyEnrollment",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="sessions",
        help_text="The device key of the phone using this session, once it "
        "has enrolled or re-linked one.",
    )
    token_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(
        max_length=32, choices=RevokeReason.choices, blank=True
    )
    last_seen_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Session {self.pk} for {self.person}"

    def is_active(self, now=None) -> bool:
        now = now or timezone.now()
        return self.revoked_at is None and now < self.expires_at


class ChanneliAccount(models.Model):
    """A person's Channel i grant and the data last read with it.

    Everything sensitive is encrypted with TOKEN_ENCRYPTION_KEY
    (`token_crypto`). The snapshot is what the issuer works from between
    renewals: Channel i is read at sign-in and again only when a credential is
    about to be issued from a snapshot older than CHANNELI_DATA_MAX_AGE_HOURS.
    """

    person = models.OneToOneField(
        Person, on_delete=models.CASCADE, related_name="channeli_account"
    )
    refresh_token = models.BinaryField(
        null=True, help_text="Encrypted. Replaced on every refresh."
    )
    access_token = models.BinaryField(null=True, help_text="Encrypted.")
    access_expires_at = models.DateTimeField(null=True, blank=True)
    snapshot = models.BinaryField(
        help_text="Encrypted person attributes from the last Channel i read."
    )
    photo = models.BinaryField(
        null=True, help_text="Encrypted display picture from the last read."
    )
    fetched_at = models.DateTimeField(
        help_text="When the snapshot was last read from Channel i."
    )
    sign_in_required_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Set when Channel i refused the stored grant; cleared by "
        "the next sign-in.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Channel i account"

    def __str__(self) -> str:
        return f"Channel i account of {self.person}"

    @property
    def has_grant(self) -> bool:
        return self.refresh_token is not None
