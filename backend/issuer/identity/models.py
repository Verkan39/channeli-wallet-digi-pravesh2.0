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
    """A wallet API session. Only the SHA-256 of the bearer token is stored."""

    person = models.ForeignKey(
        Person, on_delete=models.CASCADE, related_name="wallet_sessions"
    )
    token_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    last_seen_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Session {self.pk} for {self.person}"

    def is_active(self, now=None) -> bool:
        now = now or timezone.now()
        return self.revoked_at is None and now < self.expires_at
