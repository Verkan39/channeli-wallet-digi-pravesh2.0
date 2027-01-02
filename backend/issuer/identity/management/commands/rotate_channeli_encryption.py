"""Re-encrypts stored Channel i data with the newest TOKEN_ENCRYPTION_KEY.

To rotate: put a new key first in TOKEN_ENCRYPTION_KEY (keeping the old one
after it, comma-separated), restart, run this command, then remove the old
key. Rows that no key can decrypt are reported and left alone; those people
are asked to sign in again at their next renewal.
"""

from django.core.management.base import BaseCommand
from django.db import transaction

from issuer.identity import token_crypto
from issuer.identity.models import ChanneliAccount

_FIELDS = ("refresh_token", "access_token", "snapshot", "photo")


class Command(BaseCommand):
    help = "Re-encrypt stored Channel i tokens and data with the newest key."

    def handle(self, *args, **options) -> None:
        rotated = failed = 0
        for pk in ChanneliAccount.objects.values_list("pk", flat=True):
            with transaction.atomic():
                account = ChanneliAccount.objects.select_for_update().get(pk=pk)
                try:
                    for name in _FIELDS:
                        value = getattr(account, name)
                        if value is not None:
                            setattr(account, name, token_crypto.rotate(value))
                except token_crypto.DecryptionError:
                    failed += 1
                    continue
                account.save(update_fields=[*_FIELDS, "updated_at"])
                rotated += 1
        self.stdout.write(f"Re-encrypted {rotated} account(s); {failed} unreadable.")
