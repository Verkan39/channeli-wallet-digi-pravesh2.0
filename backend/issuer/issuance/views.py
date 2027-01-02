from __future__ import annotations

from django.db import transaction
from django.utils import timezone
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.views import APIView

from issuer.api import ApiError, conflict
from issuer.datasource.base import get_data_source
from issuer.devices.models import HolderKeyEnrollment
from issuer.devices.services import device_summary
from issuer.devices.views import device_json
from issuer.identity.models import Person

from .models import Credential
from .service import DataSourceUnavailable, reconcile, refresh_if_issuing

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

        try:
            # Outside the transaction below: reading Channel i again rotates
            # its refresh token, which must be committed whatever happens next.
            phone = _this_phone(request.auth, request.user.person)
            if phone is not None:
                refresh_if_issuing(
                    request.user.person, enrollment=phone, held=held, now=now
                )
        except DataSourceUnavailable as exc:
            raise _data_source_unavailable() from exc

        with transaction.atomic():
            # Serialises concurrent syncs, so a slot is never issued twice.
            person = Person.objects.select_for_update().get(pk=request.user.person.pk)
            # Always this phone's own device, never "the person's device":
            # a signed-in phone that has not enrolled gets nothing.
            enrollment = _this_phone(request.auth, person)
            if enrollment is None:
                active = _active_device(person)
                raise conflict(
                    "device_not_enrolled",
                    "Enrol this phone before requesting credentials.",
                    active_device=device_summary(active) if active else None,
                )
            try:
                result = reconcile(person, enrollment=enrollment, held=held, now=now)
            except DataSourceUnavailable as exc:
                raise _data_source_unavailable() from exc

        current_ids = {c.jti for c in result.current.values()}
        return Response(
            {
                "credentials": [
                    {**_summary(i.credential, now), "sd_jwt": i.sd_jwt}
                    for i in result.issued
                ],
                "delete": sorted(held - current_ids) if held is not None else [],
                "active": [_summary(c, now) for c in result.current.values()],
                "sign_in_required": _sign_in_required(person),
            },
            headers={"Cache-Control": "no-store"},
        )


def _data_source_unavailable() -> ApiError:
    return ApiError(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "data_source_unavailable",
        "Your data could not be read right now; try again later.",
    )


def _profile(person: Person) -> dict:
    """Name and account shown in the app, from the stored data (never a
    network call). `account` is the Channel i username, or the enrolment
    number; never the internal subject."""
    try:
        attributes = get_data_source().get_person(person.channel_i_subject)
    except Exception:  # noqa: BLE001 - cosmetic; never fail /me for it
        attributes = None
    if attributes is None:
        return {"name": None, "account": None}
    account = attributes.username or (
        attributes.student.enrolment_number if attributes.student else ""
    )
    return {"name": attributes.full_name or None, "account": account or None}


def _sign_in_required(person: Person) -> bool:
    """True when credentials can only be renewed after signing in again."""
    return get_data_source().sign_in_required(person.channel_i_subject)


def _active_device(person) -> HolderKeyEnrollment | None:
    return HolderKeyEnrollment.objects.filter(
        person=person, status=HolderKeyEnrollment.Status.ACTIVE
    ).first()


def _this_phone(session, person) -> HolderKeyEnrollment | None:
    """The active device linked to this session, if any."""
    if session.enrollment_id is None:
        return None
    return HolderKeyEnrollment.objects.filter(
        pk=session.enrollment_id,
        person=person,
        status=HolderKeyEnrollment.Status.ACTIVE,
    ).first()


class MeView(APIView):
    """The wallet home screen: who is signed in, their device, and the status
    of the newest credential in each slot."""

    def get(self, request) -> Response:
        now = timezone.now()
        person = request.user.person
        device = _this_phone(request.auth, person)
        active = _active_device(person)
        other = active if active is not None and active != device else None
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
                **_profile(person),
                "device": device_json(device) if device else None,
                "other_device": device_summary(other) if other else None,
                "credentials": [_summary(c, now) for c in latest.values()],
                "sign_in_required": _sign_in_required(person),
            }
        )
