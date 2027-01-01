from __future__ import annotations

from django.db import transaction
from django.utils import timezone
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.views import APIView

from issuer.api import ApiError, conflict
from issuer.devices.models import HolderKeyEnrollment
from issuer.devices.views import device_json
from issuer.identity.models import Person

from .models import Credential
from .service import DataSourceUnavailable, reconcile

_MAX_HELD = 50


def _summary(credential: Credential, now) -> dict:
    return {
        "slot": credential.slot,
        "credential_type": credential.credential_type,
        "jti": credential.jti,
        "issued_at": credential.issued_at.isoformat(),
        "expires_at": credential.expires_at.isoformat(),
        "status": credential.display_status(now),
    }


class _SyncRequest(serializers.Serializer):
    # Omitted means "not reported": nothing is treated as lost and nothing is
    # listed for deletion. An explicit list (even empty) is checked.
    held = serializers.ListField(
        child=serializers.CharField(max_length=64),
        max_length=_MAX_HELD,
        required=False,
    )


class SyncView(APIView):
    """Issues, renews, and retires the signed-in person's credentials for
    their enrolled device. The wallet sends the credential IDs it holds."""

    throttle_scope = "credentials_sync"

    def post(self, request) -> Response:
        body = _SyncRequest(data=request.data)
        body.is_valid(raise_exception=True)
        reported = body.validated_data.get("held")
        held = set(reported) if reported is not None else None
        now = timezone.now()

        with transaction.atomic():
            # Serialises concurrent syncs, so a slot is never issued twice.
            person = Person.objects.select_for_update().get(pk=request.user.person.pk)
            enrollment = HolderKeyEnrollment.objects.filter(
                person=person, status=HolderKeyEnrollment.Status.ACTIVE
            ).first()
            if enrollment is None:
                raise conflict(
                    "device_not_enrolled",
                    "Enrol this phone before requesting credentials.",
                )
            try:
                result = reconcile(person, enrollment=enrollment, held=held, now=now)
            except DataSourceUnavailable as exc:
                raise ApiError(
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                    "data_source_unavailable",
                    "Your data could not be read right now; try again later.",
                ) from exc

        current_ids = {c.jti for c in result.current.values()}
        return Response(
            {
                "credentials": [
                    {**_summary(i.credential, now), "sd_jwt": i.sd_jwt}
                    for i in result.issued
                ],
                "delete": sorted(held - current_ids) if held is not None else [],
                "active": [_summary(c, now) for c in result.current.values()],
            },
            headers={"Cache-Control": "no-store"},
        )


class MeView(APIView):
    """The wallet home screen: who is signed in, their device, and the status
    of the newest credential in each slot."""

    def get(self, request) -> Response:
        now = timezone.now()
        person = request.user.person
        device = HolderKeyEnrollment.objects.filter(
            person=person, status=HolderKeyEnrollment.Status.ACTIVE
        ).first()
        latest: dict[str, Credential] = {}
        for credential in (
            Credential.objects.filter(person=person, slot_released=False)
            .select_related("revocation")
            .order_by("issued_at")
        ):
            latest[credential.slot] = credential
        return Response(
            {
                "subject": person.channel_i_subject,
                "device": device_json(device) if device else None,
                "credentials": [_summary(c, now) for c in latest.values()],
            }
        )
