from django.db import models


class StatusList(models.Model):
    """A Token Status List: one bit per slot, `1` meaning revoked.

    Each credential is assigned a random slot (its `status_list_index`). The
    signed, compressed bitstring is built and published from these rows in M5.
    """

    uri = models.URLField(max_length=300, unique=True)
    size = models.PositiveIntegerField(help_text="Number of one-bit slots.")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.uri
