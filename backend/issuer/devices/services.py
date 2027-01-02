"""Device enrolment: proof of possession, attestation, policy, and storage."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from issuer.api import bad_request, conflict, forbidden, wallet_suspended
from issuer.identity.authentication import WalletPrincipal
from issuer.identity.models import Person, WalletSession

from .attestation import AttestationResult, unattested, verify_android_attestation
from .challenges import consume_challenge
from .models import HolderKeyEnrollment
from .proof import EnrolmentProofError, verify_enrolment_proof


@dataclass(frozen=True)
class EnrolmentOutcome:
    enrollment: HolderKeyEnrollment
    created: bool
    replaced: HolderKeyEnrollment | None = None


def device_summary(enrollment: HolderKeyEnrollment) -> dict:
    """Enough for the wallet to name the other phone, without its key."""
    return {
        "id": enrollment.pk,
        "platform": enrollment.platform,
        "registered_at": enrollment.registered_at.isoformat(),
    }


def enrol_device(
    principal: WalletPrincipal,
    *,
    proof: str,
    platform: str,
    attestation_chain: list[str],
    replace_existing: bool = False,
) -> EnrolmentOutcome:
    """Enrols this phone's key and links it to the session.

    - An already enrolled, active key of this person is re-linked to the
      session (a new sign-in on the same phone); nothing else changes.
    - A new key is enrolled when the person has no active device.
    - If another phone is active, the wallet moves here only with
      `replace_existing`: the Channel i sign-in is the proof that this person
      owns this phone. The old phone, its credentials, and every other session
      are revoked in the same transaction.
    """
    now = timezone.now()
    session = principal.session
    person = principal.person
    if person.is_suspended:  # suspended after this session was checked
        raise wallet_suspended()
    # The challenge is consumed before anything else, so every attempt, even
    # a failed one, uses it up and a proof can never be replayed.
    nonce = consume_challenge(session)
    try:
        verified = verify_enrolment_proof(
            proof,
            audience=settings.ISSUER_ID,
            nonce=nonce,
            now=now,
            iat_skew_seconds=settings.ENROLMENT_IAT_SKEW_SECONDS,
        )
    except EnrolmentProofError as exc:
        raise bad_request("invalid_enrolment_proof", str(exc), reason=exc.code) from exc

    # A known key is not attested again: the proof shows this phone still
    # holds it, and its attestation was evaluated when it was first enrolled
    # (re-checked against today's policy in _relink).
    existing = HolderKeyEnrollment.objects.filter(
        key_thumbprint=verified.thumbprint
    ).first()
    if existing is not None:
        return _relink(existing, session, now)

    attestation = _attest(platform, attestation_chain, nonce, verified.public_jwk, now)
    if (
        settings.ATTESTATION_POLICY == "require_hardware"
        and not attestation.meets_hardware_requirement
    ):
        raise forbidden(
            "attestation_insufficient",
            "This device could not prove a hardware-protected key created by "
            "the Channel i Wallet app.",
            problems=list(attestation.problems),
        )

    try:
        with transaction.atomic():
            # Serialises concurrent enrolments for the same person.
            Person.objects.select_for_update().get(pk=person.pk)
            existing = HolderKeyEnrollment.objects.filter(
                key_thumbprint=verified.thumbprint
            ).first()
            if existing is not None:  # enrolled by a concurrent request
                return _relink(existing, session, now)
            active = HolderKeyEnrollment.objects.filter(
                person=person, status=HolderKeyEnrollment.Status.ACTIVE
            ).first()
            if active is not None:
                if not replace_existing:
                    raise conflict(
                        "device_already_enrolled",
                        "Your wallet is active on another phone. Moving it here "
                        "stops it working on that phone.",
                        active_device=device_summary(active),
                    )
                _check_replacement_allowed(person, session, now)
                active.revoke("Replaced by a new phone")
            enrollment = HolderKeyEnrollment.objects.create(
                person=person,
                platform=platform,
                public_jwk=verified.public_jwk,
                key_thumbprint=verified.thumbprint,
                registered_at=now,
                last_seen_at=now,
                attestation_verified=attestation.verified,
                attestation_security_level=attestation.security_level,
                attestation_details=attestation.to_json(),
                attestation_chain=attestation_chain,
            )
            if active is not None:
                # Imported here: the issuance app depends on devices.
                from issuer.issuance.revocation import retire_replaced_device

                retire_replaced_device(active, enrollment, keep=session)
            _link(session, enrollment)
    except IntegrityError as exc:  # a concurrent request won the race
        raise conflict(
            "device_already_enrolled",
            "Another enrolment for this account or key completed first.",
        ) from exc
    return EnrolmentOutcome(enrollment, created=True, replaced=active)


def _relink(
    existing: HolderKeyEnrollment, session: WalletSession, now
) -> EnrolmentOutcome:
    if (
        existing.person_id != session.person_id
        or existing.status != HolderKeyEnrollment.Status.ACTIVE
    ):
        raise conflict(
            "key_already_registered",
            "This device key has already been registered and cannot be "
            "enrolled again. Generate a new key.",
        )
    if (
        settings.ATTESTATION_POLICY == "require_hardware"
        and not existing.attestation_details.get("meets_hardware_requirement")
    ):
        # Enrolled while the policy was "record". The key is retired and the
        # app, seeing key_already_registered, enrols a new, attested key.
        from issuer.issuance.revocation import retire_below_policy_device

        retire_below_policy_device(existing, keep=session)
        raise conflict(
            "key_already_registered",
            "This device key was enrolled before hardware attestation was "
            "required and cannot be used any more. Generate a new key.",
            reason="below_attestation_policy",
        )
    existing.last_seen_at = now
    existing.save(update_fields=["last_seen_at"])
    _link(session, existing)
    return EnrolmentOutcome(existing, created=False)


def _link(session: WalletSession, enrollment: HolderKeyEnrollment) -> None:
    session.enrollment = enrollment
    WalletSession.objects.filter(pk=session.pk).update(enrollment=enrollment)


def _check_replacement_allowed(person: Person, session: WalletSession, now) -> None:
    fresh = timedelta(minutes=settings.DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES)
    if now - session.created_at > fresh:
        raise forbidden(
            "fresh_sign_in_required",
            "Sign in to Channel i again on this phone, then move your wallet here.",
            max_age_minutes=settings.DEVICE_REPLACEMENT_FRESH_SIGNIN_MINUTES,
        )
    cooldown = timedelta(hours=settings.DEVICE_REPLACEMENT_COOLDOWN_HOURS)
    last_move = (
        HolderKeyEnrollment.objects.filter(person=person, replaced_by__isnull=False)
        .order_by("-revoked_at")
        .first()
    )
    if last_move is not None and now - last_move.revoked_at < cooldown:
        raise conflict(
            "device_change_too_soon",
            "Your wallet was moved to another phone recently. Try again later, "
            "or ask the admin.",
            retry_after=(last_move.revoked_at + cooldown).isoformat(),
        )


def _attest(
    platform: str,
    chain: list[str],
    nonce: str,
    public_jwk: dict,
    now,
) -> AttestationResult:
    if platform == HolderKeyEnrollment.Platform.IOS:
        return unattested("ios_not_attested")
    return verify_android_attestation(
        chain, challenge=nonce.encode("ascii"), enrolled_jwk=public_jwk, now=now
    )
