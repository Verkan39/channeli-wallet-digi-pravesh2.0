"""Keeping a person's credentials in line with their current data.

`reconcile` compares the credentials a person should have now (from the data
source and the eligibility rules) with the ones they hold, and:

- issues a credential for a slot with none, one expiring within
  CREDENTIAL_RENEWAL_DAYS, or one the wallet reports it no longer holds;
- revokes and reissues when the slot's data changed (claims MAC differs);
- revokes credentials for slots the person no longer qualifies for;
- revokes the person's sessions when they lose their last credential (someone
  who never qualified stays signed in with no credentials);
- revokes credentials still bound to a device that is no longer active.

Issuing needs the person's enrolled device, so the daily eligibility check
runs it with `enrollment=None` and only revokes.

Issuing also needs fresh data (`DataSource.is_fresh`). For Channel i the data
is a snapshot read at sign-in; `refresh_if_issuing` reads Channel i again, with
the stored refresh token, only when a credential is about to be issued from an
old snapshot. If that is not possible, nothing is issued and credentials
already held stay valid until they expire.
"""

from __future__ import annotations

import logging
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from issuer.datasource.base import SignInRequired, get_data_source
from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import Person, WalletSession
from issuer.signing.models import IssuerSigningKey
from issuer.signing.signers import Signer, get_active_signer
from issuer.status.allocation import (
    current_status_list,
    random_free_index,
    release_expired_slots,
)

from .claims import CredentialDraft, credentials_for
from .claims_mac import claims_mac
from .models import Credential, CredentialRevocation
from .revocation import revoke_credentials, revoke_sessions
from .sdjwt import build_credential

logger = logging.getLogger(__name__)
Reason = CredentialRevocation.Reason
_ALLOCATION_ATTEMPTS = 5


class DataSourceUnavailable(RuntimeError):
    """The person's data could not be read; nothing was changed."""


@dataclass
class Issued:
    credential: Credential
    sd_jwt: str


@dataclass
class ReconcileResult:
    issued: list[Issued] = field(default_factory=list)
    revoked: list[tuple[Credential, str]] = field(default_factory=list)
    # The newest usable credential per slot after reconciling.
    current: dict[str, Credential] = field(default_factory=dict)
    sessions_revoked: bool = False
    # A credential was due but the data was too old to issue it.
    issuing_deferred: bool = False


def reconcile(
    person: Person,
    *,
    enrollment: HolderKeyEnrollment | None,
    held: set[str] | None = None,
    now: datetime | None = None,
) -> ReconcileResult:
    """Call inside a transaction holding a lock on the person row."""
    now = now or timezone.now()
    if person.is_suspended:
        # Nothing is ever issued to a suspended person; anything still usable
        # (suspend_person revokes all, so normally nothing) is revoked.
        result = ReconcileResult()
        leftover = list(
            Credential.objects.filter(person=person, revocation__isnull=True)
        )
        revoke_credentials(leftover, Reason.SUSPENDED)
        result.revoked.extend((c, Reason.SUSPENDED) for c in leftover)
        return result
    try:
        attributes = get_data_source().get_person(person.channel_i_subject)
    except Exception as exc:  # noqa: BLE001 - any source failure is "unknown"
        # Never treat an outage as "eligible for nothing".
        raise DataSourceUnavailable(str(exc)) from exc
    desired = {d.slot: d for d in credentials_for(attributes)} if attributes else {}

    result = ReconcileResult()
    release_expired_slots(now)
    usable = list(
        Credential.objects.filter(
            person=person, revocation__isnull=True, expires_at__gt=now
        ).order_by("issued_at")
    )

    def revoke(credentials: list[Credential], reason: str) -> None:
        revoke_credentials(credentials, reason)
        result.revoked.extend((c, reason) for c in credentials)

    active_device = HolderKeyEnrollment.objects.filter(
        person=person, status=HolderKeyEnrollment.Status.ACTIVE
    ).first()
    stale = [
        c
        for c in usable
        if active_device is None or c.enrollment_id != active_device.pk
    ]
    revoke(stale, Reason.DEVICE_REVOKED)
    by_slot: dict[str, list[Credential]] = defaultdict(list)
    for credential in usable:
        if credential not in stale:
            by_slot[credential.slot].append(credential)

    for slot, credentials in by_slot.items():
        if slot not in desired:
            revoke(credentials, Reason.NO_LONGER_ELIGIBLE)

    renewal = timedelta(days=settings.CREDENTIAL_RENEWAL_DAYS)
    issuer: tuple[Signer, IssuerSigningKey] | None = None
    fresh: bool | None = None  # asked only if something is due
    for slot, draft in desired.items():
        mac = claims_mac(draft)
        credentials = by_slot.get(slot, [])
        if credentials and credentials[-1].claims_mac != mac:
            revoke(credentials, Reason.DATA_CHANGED)
            credentials = []
        latest = credentials[-1] if credentials else None
        needs_new = (
            latest is None
            or latest.expires_at - now <= renewal
            or (held is not None and latest.jti not in held)
        )
        if needs_new and enrollment is not None:
            if fresh is None:
                fresh = get_data_source().is_fresh(person.channel_i_subject, now)
            if not fresh:
                result.issuing_deferred = True
                if latest is not None:
                    result.current[slot] = latest
                continue
            issuer = issuer or _active_issuer()
            issued = _issue(person, enrollment, draft, mac, issuer, now)
            result.issued.append(issued)
            result.current[slot] = issued.credential
        elif latest is not None:
            result.current[slot] = latest

    # Losing the last credential ends the person's sessions. Someone who was
    # never eligible (no usable credentials to lose) stays signed in and
    # simply has none.
    if (
        not desired
        and usable
        and revoke_sessions(person, WalletSession.RevokeReason.NOT_ELIGIBLE)
    ):
        result.sessions_revoked = True
    return result


def issuance_due(
    person: Person,
    *,
    enrollment: HolderKeyEnrollment,
    held: set[str] | None,
    now: datetime,
) -> bool:
    """Read-only: whether reconciling now would issue at least one credential."""
    attributes = get_data_source().get_person(person.channel_i_subject)
    if attributes is None:
        return False
    renewal = timedelta(days=settings.CREDENTIAL_RENEWAL_DAYS)
    latest: dict[str, Credential] = {}
    for credential in Credential.objects.filter(
        person=person,
        enrollment=enrollment,
        revocation__isnull=True,
        expires_at__gt=now,
    ).order_by("issued_at"):
        latest[credential.slot] = credential
    for draft in credentials_for(attributes):
        current = latest.get(draft.slot)
        if (
            current is None
            or current.claims_mac != claims_mac(draft)
            or current.expires_at - now <= renewal
            or (held is not None and current.jti not in held)
        ):
            return True
    return False


def refresh_if_issuing(
    person: Person,
    *,
    enrollment: HolderKeyEnrollment,
    held: set[str] | None,
    now: datetime,
) -> None:
    """Reads the person's data again if a credential is about to be issued
    from data that is not fresh. Call outside any transaction.

    A refused Channel i grant is recorded by the data source (the person is
    asked to sign in again) and otherwise ignored here: `reconcile` then
    simply issues nothing. Raises DataSourceUnavailable if the data could not
    be read for any other reason.
    """
    subject = person.channel_i_subject
    try:
        source = get_data_source()
        if source.is_fresh(subject, now) or not issuance_due(
            person, enrollment=enrollment, held=held, now=now
        ):
            return
        source.refresh(subject, now)
    except SignInRequired:
        return
    except Exception as exc:  # noqa: BLE001 - any failure means "unknown", as in reconcile
        raise DataSourceUnavailable(str(exc)) from exc


def _active_issuer() -> tuple[Signer, IssuerSigningKey]:
    signer = get_active_signer()
    return signer, IssuerSigningKey.objects.get(kid=signer.kid)


def _issue(
    person: Person,
    enrollment: HolderKeyEnrollment,
    draft: CredentialDraft,
    mac: str,
    issuer: tuple[Signer, IssuerSigningKey],
    now: datetime,
) -> Issued:
    signer, key_row = issuer
    status_list = current_status_list()
    for _ in range(_ALLOCATION_ATTEMPTS):
        index = random_free_index(status_list)
        jti = str(uuid.uuid4())
        built = build_credential(
            draft,
            holder_jwk=enrollment.public_jwk,
            status_list_uri=status_list.uri,
            status_list_index=index,
            signer=signer,
            issuer=settings.ISSUER_ID,
            lifetime=timedelta(days=settings.CREDENTIAL_LIFETIME_DAYS),
            issued_at=now,
            jti=jti,
        )
        try:
            with transaction.atomic():
                credential = Credential.objects.create(
                    jti=jti,
                    person=person,
                    enrollment=enrollment,
                    slot=draft.slot,
                    credential_type=str(draft.credential_type),
                    issuer_key=key_row,
                    issued_at=built.issued_at,
                    expires_at=built.expires_at,
                    status_list=status_list,
                    status_list_index=index,
                    claims_mac=mac,
                )
        except IntegrityError:  # another request took the slot first
            logger.info("Status List slot %s taken concurrently; retrying.", index)
            continue
        return Issued(credential, built.compact)
    raise RuntimeError("Could not allocate a Status List slot.")
