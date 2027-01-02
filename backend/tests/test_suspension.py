"""Suspending a person: the one admin action that blocks a whole wallet.

The two reproductions from the review (an admin revoking a credential, or a
device, only for the person to get new ones) are blocked by suspending.
"""

from urllib.parse import parse_qs, urlsplit

import pytest
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model

from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import Person, Suspension, WalletSession
from issuer.issuance.models import Credential, CredentialRevocation
from issuer.issuance.revocation import (
    AlreadySuspended,
    lift_suspension,
    suspend_person,
)

from .test_status_publishing import bit, bits_of
from .wallet_client import REDIRECT_URI, FakeWallet, enrolment_proof

pytestmark = pytest.mark.django_db


@pytest.fixture
def aarav(enrolled):
    """Aarav's phone, enrolled and holding credentials."""
    response = enrolled.sync(held=[])
    assert response.status_code == 200, response.content
    enrolled.held = [c["jti"] for c in response.json()["credentials"]]
    assert enrolled.held
    return enrolled


def person() -> Person:
    return Person.objects.get(channel_i_subject="ciw-demo-aarav")


def suspend(reason="Misused the hostel card") -> Suspension:
    return suspend_person(person(), reason, "admin:warden")


class TestSuspending:
    def test_revokes_every_credential_and_ends_every_session(self, aarav):
        suspend()

        revocations = CredentialRevocation.objects.filter(
            credential__jti__in=aarav.held
        )
        assert {r.reason for r in revocations} == {"suspended"}
        assert {r.revoked_by for r in revocations} == {"admin:warden"}
        assert revocations.count() == len(aarav.held)
        assert not WalletSession.objects.filter(
            person=person(), revoked_at__isnull=True
        ).exists()

    def test_keeps_the_device_key_so_the_same_phone_can_return(self, aarav):
        suspend()
        assert HolderKeyEnrollment.objects.get(person=person()).status == "active"

    def test_the_phone_is_told_why(self, aarav):
        suspend()
        response = aarav.api("get", "/api/me")
        assert response.status_code == 401
        assert response.json()["error"] == "session_ended"
        assert response.json()["reason"] == "suspended"

    def test_reaches_the_published_status_list(
        self, aarav, client, celery_eager, django_capture_on_commit_callbacks
    ):
        credentials = list(Credential.objects.filter(jti__in=aarav.held))
        with django_capture_on_commit_callbacks(execute=True):
            suspend()
        for credential in credentials:
            token = client.get(f"/status/{credential.status_list_id}").content
            assert bit(bits_of(token.decode()), credential.status_list_index) == 1

    def test_twice_is_refused(self, aarav):
        suspend()
        with pytest.raises(AlreadySuspended):
            suspend()


class TestWhileSuspended:
    def test_sign_in_returns_to_the_app_with_an_error_and_no_code(self, aarav, client):
        suspend()
        wallet = FakeWallet(client)
        assert wallet.start().status_code == 302
        picked = wallet.pick("ciw-demo-aarav")

        redirect = urlsplit(picked["Location"])
        assert f"{redirect.scheme}://{redirect.netloc}{redirect.path}" == REDIRECT_URI
        query = parse_qs(redirect.query)
        assert query["error"] == ["wallet_suspended"]
        assert query["state"] == [wallet.state]
        assert "code" not in query

    def test_a_code_issued_just_before_is_refused(self, aarav, client):
        wallet = FakeWallet(client)
        code = wallet.login_code("ciw-demo-aarav")
        suspend()
        response = wallet.exchange(code)
        assert response.status_code == 403
        assert response.json()["error"] == "wallet_suspended"

    def test_nothing_is_issued_even_through_the_daily_job(self, aarav):
        from issuer.issuance.tasks import refresh_eligibility

        suspend()
        refresh_eligibility()
        assert not Credential.objects.filter(
            person=person(), revocation__isnull=True
        ).exists()

    def test_enrolment_is_refused(self, aarav, settings):
        # A session that somehow survived (the guard does not rely on
        # sessions having been revoked).
        from issuer.api import ApiError
        from issuer.devices.services import enrol_device
        from issuer.identity.authentication import WalletPrincipal
        from issuer.identity.sessions import create_session

        suspend()
        session, _ = create_session(person())
        with pytest.raises(ApiError) as raised:
            enrol_device(
                WalletPrincipal(person=person(), session=session),
                proof="unused",
                platform="android",
                attestation_chain=[],
            )
        assert raised.value.error_code == "wallet_suspended"


class TestTheReviewReproductionsAreBlockedBySuspending:
    def test_revoke_then_sync_gets_nothing_new(self, aarav, client):
        suspend()
        wallet = FakeWallet(client)
        wallet.start()
        assert "code" not in parse_qs(
            urlsplit(wallet.pick("ciw-demo-aarav")["Location"]).query
        )
        assert aarav.sync(held=[]).status_code == 401

    def test_revoke_device_then_enrol_a_new_key_is_refused(self, aarav, client):
        suspend()
        wallet = FakeWallet(client)
        wallet.start()
        redirect = wallet.pick("ciw-demo-aarav")["Location"]
        assert "error=wallet_suspended" in redirect


class TestLifting:
    def test_the_same_phone_signs_in_again_and_gets_new_credentials(
        self, aarav, settings
    ):
        suspension = suspend()
        lift_suspension(suspension, "Cleared by the warden", "admin:warden")

        aarav.sign_in("ciw-demo-aarav")
        nonce = aarav.api("post", "/api/devices/challenge", {}).json()["nonce"]
        proof = enrolment_proof(
            aarav.device_key, audience=settings.ISSUER_ID, nonce=nonce
        )
        relink = aarav.api(
            "post", "/api/devices/enrol", {"proof": proof, "platform": "android"}
        )
        assert relink.status_code == 200, relink.content

        fresh = aarav.sync(held=aarav.held).json()
        new_ids = {c["jti"] for c in fresh["credentials"]}
        assert new_ids and not new_ids & set(aarav.held)
        assert set(fresh["delete"]) == set(aarav.held)
        assert CredentialRevocation.objects.filter(
            credential__jti__in=aarav.held
        ).count() == len(aarav.held), "old ones stay revoked"

    def test_keeps_the_record(self, aarav):
        suspension = suspend()
        lift_suspension(suspension, "Cleared", "admin:warden")
        suspension.refresh_from_db()
        assert suspension.lifted_by == "admin:warden"
        assert suspension.lift_note == "Cleared"
        assert not person().is_suspended
        suspend("Again")
        assert person().suspensions.count() == 2


class TestAdmin:
    @pytest.fixture
    def admin_client(self, client):
        user = get_user_model().objects.create_superuser("warden", password="x-test")
        client.force_login(user)
        return client

    def test_suspend_and_lift_from_the_admin(self, aarav, admin_client):
        page = admin_client.get(f"/admin/identity/person/{person().pk}/change/")
        assert b"Suspend this person" in page.content

        added = admin_client.post(
            "/admin/identity/suspension/add/",
            {"person": person().pk, "reason": "Misused the hostel card"},
        )
        assert added.status_code == 302, added.content
        suspension = Suspension.objects.get()
        assert suspension.suspended_by == "admin:warden"
        assert CredentialRevocation.objects.filter(reason="suspended").count() == len(
            aarav.held
        )
        assert LogEntry.objects.filter(object_id=str(suspension.pk)).exists()

        again = admin_client.post(
            "/admin/identity/suspension/add/",
            {"person": person().pk, "reason": "Twice"},
        )
        assert b"already suspended" in again.content

        url = f"/admin/identity/suspension/{suspension.pk}/change/"
        assert admin_client.post(url, {"lift_note": ""}).status_code == 302
        suspension.refresh_from_db()
        assert suspension.lifted_at is None, "an empty note lifts nothing"

        assert admin_client.post(url, {"lift_note": "Cleared"}).status_code == 302
        suspension.refresh_from_db()
        assert suspension.lifted_by == "admin:warden"

    def test_a_suspension_cannot_be_deleted(self, aarav, admin_client):
        suspension = suspend()
        url = f"/admin/identity/suspension/{suspension.pk}/delete/"
        assert admin_client.get(url).status_code == 403
