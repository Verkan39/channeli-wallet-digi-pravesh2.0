import logging

from celery import shared_task
from django.db import transaction
from django.utils import timezone

from issuer.identity.models import Person

from .models import Credential
from .service import DataSourceUnavailable, reconcile

logger = logging.getLogger(__name__)


@shared_task(name="issuer.issuance.refresh_eligibility")
def refresh_eligibility() -> dict:
    """Daily: revokes credentials whose data changed or whose holder is no
    longer eligible, even if the wallet never syncs. It never issues."""
    now = timezone.now()
    person_ids = list(
        Credential.objects.filter(revocation__isnull=True, expires_at__gt=now)
        .values_list("person_id", flat=True)
        .distinct()
    )
    revoked = skipped = 0
    for person_id in person_ids:
        try:
            with transaction.atomic():
                person = Person.objects.select_for_update().get(pk=person_id)
                revoked += len(reconcile(person, enrollment=None, now=now).revoked)
        except DataSourceUnavailable:
            skipped += 1
            logger.warning("Skipped person %s: data source unavailable.", person_id)
    return {"people": len(person_ids), "revoked": revoked, "skipped": skipped}
