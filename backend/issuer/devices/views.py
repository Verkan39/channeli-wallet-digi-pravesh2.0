from __future__ import annotations

from django.conf import settings
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .attestation import MAX_CHAIN_LENGTH
from .challenges import issue_challenge
from .models import HolderKeyEnrollment
from .services import device_summary, enrol_device


def device_json(enrollment: HolderKeyEnrollment) -> dict:
    details = enrollment.attestation_details or {}
    return {
        "id": enrollment.pk,
        "platform": enrollment.platform,
        "key_thumbprint": enrollment.key_thumbprint,
        "status": enrollment.status,
        "registered_at": enrollment.registered_at.isoformat(),
        "revoked_at": enrollment.revoked_at.isoformat()
        if enrollment.revoked_at
        else None,
        "attestation": {
            "verified": enrollment.attestation_verified,
            "security_level": enrollment.attestation_security_level,
            "user_auth_per_use": details.get("user_auth_per_use"),
            "app_verified": details.get("app_verified"),
            "problems": details.get("problems", []),
        },
    }


class ChallengeView(APIView):
    """Issues a single-use enrolment nonce tied to this wallet session."""

    throttle_scope = "device_challenge"

    def post(self, request) -> Response:
        return Response(
            {
                "nonce": issue_challenge(request.auth),
                "expires_in": settings.ENROLMENT_CHALLENGE_TTL_SECONDS,
            },
            headers={"Cache-Control": "no-store"},
        )


class _EnrolRequest(serializers.Serializer):
    proof = serializers.CharField(max_length=4096)
    platform = serializers.ChoiceField(choices=HolderKeyEnrollment.Platform.choices)
    attestation_chain = serializers.ListField(
        child=serializers.CharField(max_length=24 * 1024),
        max_length=MAX_CHAIN_LENGTH,
        required=False,
        default=list,
    )
    replace_existing = serializers.BooleanField(required=False, default=False)


class EnrolView(APIView):
    """Enrols (or re-links) this phone's device key, optionally moving the
    wallet here from another phone."""

    throttle_scope = "device_enrol"

    def post(self, request) -> Response:
        body = _EnrolRequest(data=request.data)
        body.is_valid(raise_exception=True)
        outcome = enrol_device(request.user, **body.validated_data)
        return Response(
            {
                **device_json(outcome.enrollment),
                "replaced_device": device_summary(outcome.replaced)
                if outcome.replaced
                else None,
            },
            status=status.HTTP_201_CREATED if outcome.created else status.HTTP_200_OK,
        )


class DeviceListView(APIView):
    """The signed-in person's devices, newest first."""

    def get(self, request) -> Response:
        enrollments = HolderKeyEnrollment.objects.filter(person=request.user.person)
        return Response({"devices": [device_json(e) for e in enrollments]})
