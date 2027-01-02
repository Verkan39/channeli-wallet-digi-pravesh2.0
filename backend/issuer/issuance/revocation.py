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
| Admin suspends the person       | all                  | all revoked           |

Every revoked session records why, so the old phone can tell its user what
happened (see `WalletSession.RevokeReason`).
"""

from __future__ import annotations

from collections.abc import Iterable

from django.db import transaction
from django.utils import timezone

from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import Person, Suspension, WalletSession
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


@transaction.atomic
def retire_below_policy_device(
    enrollment: HolderKeyEnrollment, keep: WalletSession
) -> int:
    """Revokes a device whose key was enrolled under a weaker attestation
    policy, and its credentials, when its owner next links it. `keep` (the
    owner's current session) stays, so the phone can enrol a new key at once;
    other sessions end, since a key that is not hardware-bound may have been
    copied."""
    enrollment.revoke("Enrolled before hardware attestation was required")
    count = revoke_credentials(
        enrollment.credentials.filter(revocation__isnull=True),
        Reason.DEVICE_REVOKED,
    )
    revoke_sessions(
        enrollment.person, WalletSession.RevokeReason.DEVICE_REVOKED, keep=keep
    )
    return count


class AlreadySuspended(Exception):
    pass


@transaction.atomic
def suspend_person(person: Person, reason: str, suspended_by: str) -> Suspension:
    """Blocks the person's wallet until lifted: every credential is revoked
    (so gates see it on their next Status List sync, even if the phone stays
    offline) and every session ends with reason `suspended`. Their device key
    stays enrolled, so after lifting the same phone just signs in again.
    Sign-in, enrolment, and issuance check `Person.is_suspended`."""
    Person.objects.select_for_update().get(pk=person.pk)
    if person.is_suspended:
        raise AlreadySuspended(str(person))
    suspension = Suspension.objects.create(
        person=person, reason=reason, suspended_by=suspended_by
    )
    revoke_credentials(
        Credential.objects.filter(person=person, revocation__isnull=True),
        Reason.SUSPENDED,
        suspended_by,
    )
    revoke_sessions(person, WalletSession.RevokeReason.SUSPENDED)
    return suspension


@transaction.atomic
def lift_suspension(suspension: Suspension, note: str, lifted_by: str) -> None:
    """Ends a suspension. Nothing is re-issued or un-revoked: the person signs
    in again and their next sync issues new credentials."""
    if suspension.lifted_at is None:
        suspension.lifted_at = timezone.now()
        suspension.lifted_by = lifted_by
        suspension.lift_note = note
        suspension.save(update_fields=["lifted_at", "lifted_by", "lift_note"])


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
