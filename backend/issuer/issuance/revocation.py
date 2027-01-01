"""Revoking credentials, devices, and sessions.

| Event                                  | Credentials          | Sessions |
|----------------------------------------|----------------------|----------|
| Data changed                           | old one for the slot | kept     |
| No longer eligible for one slot        | that one             | kept     |
| Eligible for nothing                   | all                  | revoked  |
| Device revoked                         | all on the device    | revoked  |
| Admin revokes one credential           | that one             | kept     |
"""

from __future__ import annotations

from collections.abc import Iterable

from django.db import transaction
from django.utils import timezone

from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import Person, WalletSession

from .models import Credential, CredentialRevocation

Reason = CredentialRevocation.Reason


def revoke_credentials(
    credentials: Iterable[Credential], reason: str, revoked_by: str = "system"
) -> int:
    """Revokes each credential not already revoked; returns how many."""
    now = timezone.now()
    rows = [
        CredentialRevocation(
            credential=credential, revoked_at=now, reason=reason, revoked_by=revoked_by
        )
        for credential in credentials
        if not credential.is_revoked
    ]
    CredentialRevocation.objects.bulk_create(rows, ignore_conflicts=True)
    return len(rows)


def revoke_sessions(person: Person) -> int:
    return WalletSession.objects.filter(person=person, revoked_at__isnull=True).update(
        revoked_at=timezone.now()
    )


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
    revoke_sessions(enrollment.person)
    return count
