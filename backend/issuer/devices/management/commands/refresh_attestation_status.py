from django.core.management.base import BaseCommand

from issuer.devices.revocation import refresh_revocation_list


class Command(BaseCommand):
    help = (
        "Download Google's Android attestation revocation list into the cache "
        "now (Celery beat also refreshes it every six hours)."
    )

    def handle(self, *args, **options) -> None:
        count = refresh_revocation_list()
        self.stdout.write(self.style.SUCCESS(f"Cached {count} revoked serials."))
