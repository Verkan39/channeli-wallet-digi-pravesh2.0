"""Revoking credentials, devices, and sessions.

| Event                           | Credentials          | Sessions              |
|---------------------------------|----------------------|-----------------------|
| Data changed                    | old one for the slot | kept                  |
| No longer eligible for one slot | that one             | kept                  |
| Lost every credential           | all                  | all revoked           |
| Never eligible for any          | none                 | kept (has none)       |
| Device revoked (admin)          | all on the device    | all revoked           |
| Wallet moved to a new phone     | all on the old phone | all but the new one's |
| Admin revokes one credential    | that one             | kept                  |

Every revoked session records why, so the old phone can tell its user what
happened (see `WalletSession.RevokeReason`).
"""

from __future__ import annotations

from collections.abc import Iterable

from django.db import transaction
from django.utils import timezone

from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import Person, WalletSession
from issuer.status.tasks import schedule_publish

from .models import Credential, CredentialRevocation

Reason = CredentialRevocation.Reason


def revoke_credentials(
    credentials: Iterable[Credential], reason: str, revoked_by: str = "system"
) -> int:
    """Revokes each credential not already revoked; returns how many.

    The affected Status Lists are re-published shortly after the transaction
    commits, so verifiers learn about the revocation at their next sync.
    """
    now = timezone.now()
    rows = [
        CredentialRevocation(
            credential=credential, revoked_at=now, reason=reason, revoked_by=revoked_by
        )
        for credential in credentials
        if not credential.is_revoked
    ]
    CredentialRevocation.objects.bulk_create(rows, ignore_conflicts=True)
    schedule_publish(row.credential.status_list_id for row in rows)
    return len(rows)


def revoke_sessions(
    person: Person, reason: str, *, keep: WalletSession | None = None
) -> int:
    """Revokes the person's open sessions, except `keep`; returns how many."""
    sessions = WalletSession.objects.filter(person=person, revoked_at__isnull=True)
    if keep is not None:
        sessions = sessions.exclude(pk=keep.pk)
    return sessions.update(revoked_at=timezone.now(), revoke_reason=reason)


@transaction.atomic
def revoke_device(
    enrollment: HolderKeyEnrollment, reason: str, revoked_by: str = "system"
) -> int:
    """Revokes a device, every credential bound to it, and the person's
    sessions (a thief may hold the session as well as the phone)."""
    enrollment.revoke(reason)
    count = revoke_credentials(
        enrollment.credentials.filter(revocation__isnull=True),
        Reason.DEVICE_REVOKED,
        revoked_by,
    )
    revoke_sessions(enrollment.person, WalletSession.RevokeReason.DEVICE_REVOKED)
    return count


def retire_replaced_device(
    old: HolderKeyEnrollment, new: HolderKeyEnrollment, keep: WalletSession
) -> int:
    """Finishes a move to a new phone: the old phone's credentials and every
    session except the new phone's are revoked. Returns the credential count.

    Call inside the enrolment transaction, after `old` was revoked and `new`
    created, so a failure rolls the whole move back.
    """
    old.replaced_by = new
    old.save(update_fields=["replaced_by"])
    count = revoke_credentials(
        old.credentials.filter(revocation__isnull=True), Reason.DEVICE_REPLACED
    )
    revoke_sessions(old.person, WalletSession.RevokeReason.DEVICE_REPLACED, keep=keep)
    return count
