from django.core.management.base import BaseCommand, CommandError

from issuer.status.builder import publish_status_list
from issuer.status.models import StatusList


class Command(BaseCommand):
    help = (
        "Sign and publish every Status List now. Celery does this after "
        "revocations and hourly; use this without a worker, or to force it."
    )

    def handle(self, *args, **options) -> None:
        failures = 0
        for status_list in StatusList.objects.all():
            try:
                published = publish_status_list(status_list.pk)
            except Exception as exc:  # noqa: BLE001 - reported below
                failures += 1
                self.stderr.write(f"{status_list.uri}: not published ({exc})")
            else:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"{published.uri}: version {published.version}, "
                        f"{published.revoked_count} revoked"
                    )
                )
        if failures:
            raise CommandError(f"{failures} list(s) could not be published.")
