"""Status List slot allocation.

A credential holds its slot from issuance until STATUS_LIST_SLOT_REUSE_DAYS
after it expires; after that the slot is released and may be given to a new
credential. Indexes are chosen uniformly at random among free slots, so an
index reveals nothing about issuance order or how many credentials exist.

The database's partial unique index on (status_list, status_list_index) for
held slots is the final guarantee: if two requests race for the same index,
one insert fails and the caller picks again.
"""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta

from django.conf import settings
from django.db import transaction

from .models import StatusList

logger = logging.getLogger(__name__)

_MAX_ATTEMPTS = 64


class StatusListFull(RuntimeError):
    """No free slot could be found (only possible with tiny test lists)."""


def release_expired_slots(now: datetime) -> int:
    """Marks slots of credentials expired longer than the reuse delay free."""
    from issuer.issuance.models import Credential

    cutoff = now - timedelta(days=settings.STATUS_LIST_SLOT_REUSE_DAYS)
    return Credential.objects.filter(slot_released=False, expires_at__lt=cutoff).update(
        slot_released=True
    )


def held_slots(status_list: StatusList) -> int:
    return status_list.credentials.filter(slot_released=False).count()


def fill_level(status_list: StatusList) -> float:
    return held_slots(status_list) / status_list.size


def current_status_list() -> StatusList:
    """The newest list below STATUS_LIST_MAX_FILL, creating one if needed.

    With the default 2^20 slots a single list is expected to last
    indefinitely; a second list is a safety net only.
    """
    status_list = StatusList.objects.order_by("-id").first()
    if status_list is not None:
        fill = fill_level(status_list)
        if fill > settings.STATUS_LIST_WARN_FILL:
            logger.warning(
                "Status List %s is %.0f%% full.", status_list.uri, fill * 100
            )
        if fill < settings.STATUS_LIST_MAX_FILL:
            return status_list
    return _create_status_list()


def random_free_index(status_list: StatusList) -> int:
    """A uniformly random slot not currently held."""
    held = status_list.credentials.filter(slot_released=False)
    for _ in range(_MAX_ATTEMPTS):
        index = secrets.randbelow(status_list.size)
        if not held.filter(status_list_index=index).exists():
            return index
    raise StatusListFull(f"No free slot found in {status_list.uri}.")


@transaction.atomic
def _create_status_list() -> StatusList:
    status_list = StatusList.objects.create(
        uri=f"{settings.ISSUER_ID}/status/pending", size=settings.STATUS_LIST_SIZE
    )
    status_list.uri = f"{settings.ISSUER_ID.rstrip('/')}/status/{status_list.pk}"
    status_list.save(update_fields=["uri"])
    # Publish right after commit, without the revocation debounce or a worker,
    # so the URI works before any credential pointing at it reaches a gate.
    transaction.on_commit(
        lambda status_list_id=status_list.pk: _publish_new_list(status_list_id),
        robust=True,
    )
    logger.info(
        "Created Status List %s with %d slots.", status_list.uri, status_list.size
    )
    return status_list


def _publish_new_list(status_list_id: int) -> None:
    from .builder import publish_status_list
    from .tasks import schedule_publish

    try:
        publish_status_list(status_list_id)
    except Exception:
        logger.exception(
            "Could not publish new Status List %s now; queued instead.", status_list_id
        )
        schedule_publish([status_list_id])
