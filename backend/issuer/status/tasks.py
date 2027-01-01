"""When Status Lists are published.

- After a revocation commits, `schedule_publish` queues a publish of each
  affected list. A cache flag debounces bursts: while a publish is pending,
  further revocations of that list are covered by it. The task clears the
  flag before reading the database, so any revocation committed after that
  point schedules another publish.
- Celery beat re-signs every list at least every STATUS_LIST_RESIGN_MINUTES,
  so the signed `iat` stays fresh even when nothing changes.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from celery import shared_task
from django.conf import settings
from django.core.cache import cache
from django.db import transaction

from .builder import publish_status_list
from .models import StatusList

logger = logging.getLogger(__name__)


def _pending_key(status_list_id: int) -> str:
    return f"status:publish-pending:{status_list_id}"


def schedule_publish(status_list_ids: Iterable[int]) -> None:
    """Queues a debounced publish of each list once the transaction commits.

    A failure to queue (for example Redis being down) is logged and does not
    fail the revocation: the hourly re-sign still publishes it.
    """
    for status_list_id in set(status_list_ids):
        transaction.on_commit(
            lambda status_list_id=status_list_id: _enqueue(status_list_id),
            robust=True,
        )


def _enqueue(status_list_id: int) -> None:
    debounce = settings.STATUS_LIST_PUBLISH_DEBOUNCE_SECONDS
    if cache.add(_pending_key(status_list_id), True, timeout=debounce + 120):
        publish_status_list_task.apply_async(args=[status_list_id], countdown=debounce)


@shared_task(name="issuer.status.publish_status_list")
def publish_status_list_task(status_list_id: int) -> int:
    cache.delete(_pending_key(status_list_id))
    return publish_status_list(status_list_id).version


@shared_task(name="issuer.status.publish_all_status_lists")
def publish_all_status_lists() -> dict:
    """Re-signs every list. One failing list does not stop the others."""
    published, failed = 0, 0
    for status_list_id in StatusList.objects.values_list("pk", flat=True):
        try:
            publish_status_list(status_list_id)
            published += 1
        except Exception:
            failed += 1
            logger.exception("Could not publish Status List %s.", status_list_id)
    return {"published": published, "failed": failed}
