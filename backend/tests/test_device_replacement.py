"""Moving the wallet to a new phone, and sessions bound to their own phone.

The Channel i sign-in proves that a person owns the phone they sign in on, so
a new phone may take over the wallet. The old phone, its credentials, and its
sessions are revoked in the same step (see docs: "Changing phones").
"""

from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.utils import timezone

from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import WalletSession
from issuer.issuance.models import Credential, CredentialRevocation
from issuer.jose import jwk_thumbprint, public_jwk

from .test_status_publishing import bit, bits_of
from .wallet_client import FakeWallet, enrolment_proof

pytestmark = pytest.mark.django_db
Reason = CredentialRevocation.Reason


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def enrol(wallet, settings, key, **body):
    nonce = wallet.api("post", "/api/devices/challenge", {}).json()["nonce"]
    proof = enrolment_proof(key, audience=settings.ISSUER_ID, nonce=nonce)
    return wallet.api(
        "post",
        "/api/devices/enrol",
        {"proof": proof, "platform": "android", **body},
    )


def phone(client, subject="ciw-demo-aarav") -> FakeWallet:
    """Another phone signing in to the same (or another) account."""
    wallet = FakeWallet(client)
    wallet.sign_in(subject)
    return wallet


def session_of(wallet) -> WalletSession:
    from issuer.identity.sessions import hash_token

    return WalletSession.objects.get(token_hash=hash_token(wallet.token))


@pytest.fixture
def phone_a(enrolled):
    """Aarav's current phone, enrolled and holding credentials."""
    response = enrolled.sync(held=[])
    assert response.status_code == 200, response.content
    enrolled.held = [c["jti"] for c in response.json()["credentials"]]
    return enrolled


class TestAskingFirst:
    def test_a_second_phone_is_told_a_wallet_is_active_elsewhere(
        self, phone_a, client, settings
    ):
        phone_b = phone(client)
        response = enrol(phone_b, settings, new_key())

        assert response.status_code == 409
        body = response.json()
        assert body["error"] == "device_already_enrolled"
        active = HolderKeyEnrollment.objects.get(status="active")
        assert body["active_device"] == {
            "id": active.pk,
            "platform": "android",
            "registered_at": active.registered_at.isoformat(),
        }
        # Nothing changed for phone A.
        assert phone_a.sync(held=phone_a.held).status_code == 200

    def test_me_shows_the_other_phone_before_moving(self, phone_a, client):
        phone_b = phone(client)
        me = phone_b.api("get", "/api/me").json()
        assert me["device"] is None
        assert me["other_device"]["id"] == HolderKeyEnrollment.objects.get().pk

        mine = phone_a.api("get", "/api/me").json()
        assert mine["device"]["id"] == HolderKeyEnrollment.objects.get().pk
        assert mine["other_device"] is None


class TestMovingTheWallet:
    def test_the_new_phone_takes_over_and_the_old_one_stops(
        self, phone_a, client, settings
    ):
        old = HolderKeyEnrollment.objects.get()
        phone_b = phone(client)
        key_b = new_key()

        response = enrol(phone_b, settings, key_b, replace_existing=True)

        assert response.status_code == 201, response.content
        body = response.json()
        assert body["status"] == "active"
        assert body["key_thumbprint"] == jwk_thumbprint(public_jwk(key_b.public_key()))
        assert body["replaced_device"]["id"] == old.pk

        # The old phone is revoked, with an audit trail to the new one.
        old.refresh_from_db()
        new = HolderKeyEnrollment.objects.get(status="active")
        assert old.status == "revoked"
        assert old.revoke_reason == "Replaced by a new phone"
        assert old.replaced_by == new

        # Its credentials are revoked for the new reason.
        for jti in phone_a.held:
            credential = Credential.objects.get(jti=jti)
            assert credential.revocation.reason == Reason.DEVICE_REPLACED

        # Its session ends with a reason the app can show.
        ended = phone_a.sync(held=phone_a.held)
        assert ended.status_code == 401
        assert ended["WWW-Authenticate"] == 'Bearer realm="wallet"'
        assert ended.json()["error"] == "session_ended"
        assert ended.json()["reason"] == "device_replaced"
        assert "another phone" in ended.json()["detail"]
        assert ended.json()["ended_at"] == session_of(phone_a).revoked_at.isoformat()

        # The new phone keeps its session and gets fresh credentials.
        assert session_of(phone_b).revoked_at is None
        assert session_of(phone_b).enrollment == new
        synced = phone_b.sync(held=[])
        assert synced.status_code == 200, synced.content
        issued = [c["jti"] for c in synced.json()["credentials"]]
        assert len(issued) == len(phone_a.held)
        assert set(
            Credential.objects.filter(jti__in=issued).values_list(
                "enrollment", flat=True
            )
        ) == {new.pk}

    def test_every_other_session_ends_too(self, phone_a, client, settings):
        spare = phone(client)  # e.g. a forgotten sign-in on another phone
        phone_b = phone(client)
        enrol(phone_b, settings, new_key(), replace_existing=True)

        assert session_of(spare).revoke_reason == "device_replaced"
        assert session_of(phone_a).revoke_reason == "device_replaced"
        assert session_of(phone_b).revoked_at is None

    def test_revocations_reach_the_published_status_list(
        self,
        phone_a,
        client,
        settings,
        celery_eager,
        django_capture_on_commit_callbacks,
    ):
        student = Credential.objects.get(jti__in=phone_a.held, slot="student")
        phone_b = phone(client)
        with django_capture_on_commit_callbacks(execute=True):
            enrol(phone_b, settings, new_key(), replace_existing=True)

        token = client.get(f"/status/{student.status_list_id}").content.decode()
        assert bit(bits_of(token), student.status_list_index) == 1

    def test_a_first_enrolment_needs_no_flag(self, wallet, settings, issuer_key):
        wallet.sign_in("ciw-demo-diya")
        response = enrol(wallet, settings, new_key(), replace_existing=True)
        assert response.status_code == 201
        assert response.json()["replaced_device"] is None


class TestGuards:
    def test_moving_needs_a_fresh_sign_in(self, phone_a, client, settings):
        phone_b = phone(client)
        WalletSession.objects.filter(pk=session_of(phone_b).pk).update(
            created_at=timezone.now() - timedelta(minutes=11)
        )

        response = enrol(phone_b, settings, new_key(), replace_existing=True)

        assert response.status_code == 403
        assert response.json()["error"] == "fresh_sign_in_required"
        assert response.json()["max_age_minutes"] == 10
        assert HolderKeyEnrollment.objects.get(status="active").replaced_by is None
        assert phone_a.sync(held=phone_a.held).status_code == 200

    def test_one_move_per_cooldown(self, phone_a, client, settings):
        phone_b = phone(client)
        assert (
            enrol(phone_b, settings, new_key(), replace_existing=True).status_code
            == 201
        )
        moved_at = HolderKeyEnrollment.objects.get(status="revoked").revoked_at

        phone_c = phone(client)
        refused = enrol(phone_c, settings, new_key(), replace_existing=True)
        assert refused.status_code == 409
        assert refused.json()["error"] == "device_change_too_soon"
        assert (
            refused.json()["retry_after"]
            == (moved_at + timedelta(hours=24)).isoformat()
        )
        assert phone_b.sync(held=[]).status_code == 200

        # After the cooldown, with a fresh sign-in, the move is allowed.
        HolderKeyEnrollment.objects.filter(status="revoked").update(
            revoked_at=timezone.now() - timedelta(hours=25)
        )
        phone_c = phone(client)
        assert (
            enrol(phone_c, settings, new_key(), replace_existing=True).status_code
            == 201
        )

    def test_an_admin_removal_does_not_start_a_cooldown(
        self, phone_a, client, settings
    ):
        from issuer.issuance.revocation import revoke_device

        revoke_device(HolderKeyEnrollment.objects.get(), "lost phone")
        phone_b = phone(client)
        assert enrol(phone_b, settings, new_key()).status_code == 201

    def test_cooldown_is_configurable(self, phone_a, client, settings):
        settings.DEVICE_REPLACEMENT_COOLDOWN_HOURS = 0
        enrol(phone(client), settings, new_key(), replace_existing=True)
        second = enrol(phone(client), settings, new_key(), replace_existing=True)
        assert second.status_code == 201


class TestSessionsBelongToTheirPhone:
    def test_a_signed_in_phone_without_a_device_gets_no_credentials(
        self, phone_a, client
    ):
        phone_b = phone(client)
        response = phone_b.sync(held=[])

        assert response.status_code == 409
        assert response.json()["error"] == "device_not_enrolled"
        assert response.json()["active_device"]["id"] == (
            HolderKeyEnrollment.objects.get().pk
        )
        # Phone A's credentials were not touched or reissued.
        assert Credential.objects.count() == len(phone_a.held)
        assert phone_a.sync(held=phone_a.held).json()["credentials"] == []

    def test_signing_in_again_relinks_the_same_key(self, phone_a, settings):
        old_session = session_of(phone_a)
        phone_a.api("post", "/api/auth/logout")
        phone_a.sign_in("ciw-demo-aarav")

        unlinked = phone_a.sync(held=phone_a.held)
        assert unlinked.status_code == 409  # not linked to this session yet

        relinked = enrol(phone_a, settings, phone_a.device_key)
        assert relinked.status_code == 200
        assert relinked.json()["replaced_device"] is None
        assert phone_a.sync(held=phone_a.held).json()["credentials"] == []
        assert not CredentialRevocation.objects.exists()
        assert old_session.pk != session_of(phone_a).pk

    def test_a_key_that_met_the_policy_relinks_without_attesting_again(
        self, phone_a, settings
    ):
        HolderKeyEnrollment.objects.update(
            attestation_details={"meets_hardware_requirement": True}
        )
        settings.ATTESTATION_POLICY = "require_hardware"
        phone_a.sign_in("ciw-demo-aarav")
        assert enrol(phone_a, settings, phone_a.device_key).status_code == 200


class TestPolicyTightenedAfterEnrolment:
    """A key enrolled while the policy was "record" is not re-linked once
    hardware attestation is required: it is retired, and the phone enrols a
    new, attested key (the app does this on key_already_registered)."""

    def test_the_old_key_is_retired_and_a_new_attested_key_enrols(
        self, phone_a, settings, attestation_root
    ):
        from .test_enrolment import enrol as attested_enrol

        settings.ATTESTATION_POLICY = "require_hardware"
        old = HolderKeyEnrollment.objects.get(status="active")
        phone_a.sign_in("ciw-demo-aarav")
        current = session_of(phone_a)

        response = enrol(phone_a, settings, phone_a.device_key)

        assert response.status_code == 409
        assert response.json()["error"] == "key_already_registered"
        assert response.json()["reason"] == "below_attestation_policy"
        old.refresh_from_db()
        assert old.status == "revoked"
        assert not Credential.objects.filter(
            enrollment=old, revocation__isnull=True
        ).exists()
        current.refresh_from_db()
        assert current.revoked_at is None, "the owner's session is kept"

        new = attested_enrol(phone_a, settings, new_key(), root=attestation_root)
        assert new.status_code == 201, "no 'active on another phone' conflict"
        assert phone_a.sync(held=[]).json()["credentials"]


class TestSessionEndedReasons:
    def test_logout(self, enrolled):
        enrolled.api("post", "/api/auth/logout")
        response = enrolled.api("get", "/api/me")
        assert response.status_code == 401
        assert response.json()["error"] == "session_ended"
        assert response.json()["reason"] == "logout"

    def test_expired(self, enrolled):
        WalletSession.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        response = enrolled.api("get", "/api/me")
        assert response.json()["error"] == "session_ended"
        assert response.json()["reason"] == "expired"

    def test_admin_device_removal(self, enrolled):
        from issuer.issuance.revocation import revoke_device

        revoke_device(HolderKeyEnrollment.objects.get(), "lost phone")
        response = enrolled.api("get", "/api/me")
        assert response.json()["reason"] == "device_revoked"

    def test_admin_session_revocation(self, enrolled, admin_client):
        admin_client.post(
            "/admin/identity/walletsession/",
            {
                "action": "revoke_sessions",
                "_selected_action": [session_of(enrolled).pk],
            },
        )
        assert enrolled.api("get", "/api/me").json()["reason"] == "admin"

    def test_an_unknown_token_says_nothing_more(self, wallet, db):
        response = wallet.api("get", "/api/me", token="ciw_s_" + "A" * 43)
        assert response.status_code == 401
        assert response.json()["error"] == "authentication_failed"
        assert "reason" not in response.json()
