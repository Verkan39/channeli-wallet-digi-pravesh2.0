"""Device enrolment: proof of possession, attestation, policy, and storage."""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from issuer.api import bad_request, conflict, forbidden
from issuer.identity.authentication import WalletPrincipal
from issuer.identity.models import Person

from .attestation import AttestationResult, unattested, verify_android_attestation
from .challenges import consume_challenge
from .models import HolderKeyEnrollment
from .proof import EnrolmentProofError, verify_enrolment_proof


@dataclass(frozen=True)
class EnrolmentOutcome:
    enrollment: HolderKeyEnrollment
    created: bool


def enrol_device(
    principal: WalletPrincipal,
    *,
    proof: str,
    platform: str,
    attestation_chain: list[str],
) -> EnrolmentOutcome:
    now = timezone.now()
    # The challenge is consumed before anything else, so every attempt, even
    # a failed one, uses it up and a proof can never be replayed.
    nonce = consume_challenge(principal.session)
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
            Person.objects.select_for_update().get(pk=principal.person.pk)
            existing = HolderKeyEnrollment.objects.filter(
                key_thumbprint=verified.thumbprint
            ).first()
            if existing is not None:
                if (
                    existing.person_id == principal.person.pk
                    and existing.status == HolderKeyEnrollment.Status.ACTIVE
                ):
                    # A retry of a completed enrolment: return it unchanged.
                    existing.last_seen_at = now
                    existing.save(update_fields=["last_seen_at"])
                    return EnrolmentOutcome(existing, created=False)
                raise conflict(
                    "key_already_registered",
                    "This device key has already been registered and cannot be "
                    "enrolled again. Generate a new key.",
                )
            if HolderKeyEnrollment.objects.filter(
                person=principal.person, status=HolderKeyEnrollment.Status.ACTIVE
            ).exists():
                raise conflict(
                    "device_already_enrolled",
                    "Another device is already enrolled for this account. Revoke "
                    "it first, then enrol this device.",
                )
            enrollment = HolderKeyEnrollment.objects.create(
                person=principal.person,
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
    except IntegrityError as exc:  # a concurrent request won the race
        raise conflict(
            "device_already_enrolled",
            "Another enrolment for this account or key completed first.",
        ) from exc
    return EnrolmentOutcome(enrollment, created=True)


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
