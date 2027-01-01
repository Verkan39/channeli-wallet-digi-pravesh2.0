from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone


class StatusList(models.Model):
    """A Token Status List: one bit per slot, `1` meaning revoked.

    Each credential is assigned a random slot (its `status_list_index`). The
    latest signed, compressed bitstring is stored here and served at `uri`;
    it is re-signed after every revocation and at least hourly.
    """

    uri = models.URLField(max_length=300, unique=True)
    size = models.PositiveIntegerField(help_text="Number of one-bit slots.")
    created_at = models.DateTimeField(auto_now_add=True)

    # The latest published version (only the latest is kept; publishes are
    # logged). Empty until the list is first published.
    version = models.PositiveIntegerField(default=0)
    token = models.TextField(blank=True, help_text="The signed statuslist+jwt.")
    token_digest = models.CharField(max_length=64, blank=True)
    issued_at = models.DateTimeField(
        null=True, blank=True, help_text="The token's iat (when it was signed)."
    )
    ttl_seconds = models.PositiveIntegerField(default=86400)
    issuer_key = models.ForeignKey(
        "signing.IssuerSigningKey",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        db_column="issuer_kid",
        related_name="status_lists",
        help_text="The key that signed the latest version.",
    )
    revoked_count = models.PositiveIntegerField(
        default=0, help_text="Bits set to 1 in the latest version."
    )

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.uri

    @property
    def is_published(self) -> bool:
        return bool(self.token)

    def is_stale(self, now=None) -> bool:
        """True if never published or the newest signature is older than
        STATUS_LIST_STALE_AFTER_MINUTES (well before verifiers' 24 hours)."""
        if self.issued_at is None:
            return True
        now = now or timezone.now()
        return now - self.issued_at > timedelta(
            minutes=settings.STATUS_LIST_STALE_AFTER_MINUTES
        )
