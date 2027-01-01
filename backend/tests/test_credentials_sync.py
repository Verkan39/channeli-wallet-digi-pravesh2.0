import hashlib
import json
from datetime import timedelta

import pytest
from django.forms.models import model_to_dict
from django.utils import timezone

from issuer.datasource.models import ResidentialInformation, Role
from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import WalletSession
from issuer.issuance.models import Credential, CredentialRevocation
from issuer.issuance.revocation import revoke_device
from issuer.issuance.tasks import refresh_eligibility
from issuer.jose import (
    b64url_decode,
    b64url_encode,
    jwk_thumbprint,
    public_jwk,
    verify_jws,
)
from issuer.signing.models import IssuerSigningKey
from issuer.status.models import StatusList

from .wallet_client import FakeWallet

pytestmark = pytest.mark.django_db
Reason = CredentialRevocation.Reason


def verify_received(sd_jwt: str, device_key) -> tuple[dict, dict]:
    """Checks a credential as the wallet would; returns (payload, claims)."""
    issuer_jwk = IssuerSigningKey.objects.get(state="active").public_jwk
    jwt, *disclosures, empty = sd_jwt.split("~")
    assert empty == ""
    header, payload = verify_jws(jwt, issuer_jwk, expected_typ="ciw+sd-jwt")
    assert jwk_thumbprint(payload["cnf"]["jwk"]) == jwk_thumbprint(
        public_jwk(device_key.public_key())
    )
    digests = {b64url_encode(hashlib.sha256(d.encode()).digest()) for d in disclosures}
    assert digests == set(payload["_sd"])
    claims = {}
    for disclosure in disclosures:
        _, name, value = json.loads(b64url_decode(disclosure))
        claims[name] = value
    return payload, claims


def ids(response, key="credentials") -> dict[str, str]:
    return {c["slot"]: c["jti"] for c in response.json()[key]}


def reason_of(jti: str) -> str | None:
    credential = Credential.objects.get(jti=jti)
    return credential.revocation.reason if credential.is_revoked else None


class TestFirstSync:
    def test_issues_each_eligible_credential_bound_to_the_device(
        self, enrolled, settings
    ):
        response = enrolled.sync(held=[])

        assert response.status_code == 200, response.content
        assert response["Cache-Control"] == "no-store"
        body = response.json()
        assert {c["slot"] for c in body["credentials"]} == {"student", "residence"}
        assert body["delete"] == []
        assert ids(response, "active") == ids(response)
        for item in body["credentials"]:
            payload, claims = verify_received(item["sd_jwt"], enrolled.device_key)
            stored = Credential.objects.get(jti=item["jti"])
            assert (
                payload["jti"] == item["jti"] and payload["iss"] == settings.ISSUER_ID
            )
            assert payload["exp"] - payload["iat"] == 30 * 24 * 3600
            assert payload["status"]["status_list"] == {
                "uri": stored.status_list.uri,
                "idx": stored.status_list_index,
            }
            assert stored.enrollment.status == "active"
            assert item["status"] == "valid"
        _, residence = verify_received(
            next(c["sd_jwt"] for c in body["credentials"] if c["slot"] == "residence"),
            enrolled.device_key,
        )
        assert residence["hostel_name"] == "Rajendra Bhawan"

    def test_a_person_with_two_staff_roles_gets_two_credentials(
        self, client, settings, issuer_key, seeded_login
    ):
        wallet = FakeWallet(client)
        wallet.sign_in("ciw-demo-anil")
        key = wallet.enrol_device(settings.ISSUER_ID)

        response = wallet.sync(held=[])

        roles = {
            verify_received(c["sd_jwt"], key)[1]["role"]
            for c in response.json()["credentials"]
        }
        assert roles == {"FacultyMember", "NonTeachingStaff"}

    def test_refuses_without_an_enrolled_device(self, wallet, issuer_key):
        wallet.sign_in("ciw-demo-diya")
        response = wallet.sync()
        assert response.status_code == 409
        assert response.json()["error"] == "device_not_enrolled"

    def test_the_backend_stores_no_claim_values(self, enrolled):
        enrolled.sync(held=[])
        stored = json.dumps(
            [model_to_dict(c) for c in Credential.objects.all()], default=str
        )
        for value in ("Rajendra Bhawan", "A-101", "23114001", "Computer Science"):
            assert value not in stored


class TestLaterSyncs:
    def test_nothing_changes_when_all_is_current(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        again = enrolled.sync(held=list(first.values()))

        assert again.json()["credentials"] == []
        assert again.json()["delete"] == []
        assert ids(again, "active") == first

    def test_omitting_held_reissues_nothing_and_deletes_nothing(self, enrolled):
        enrolled.sync(held=[])
        response = enrolled.sync()
        assert response.json()["credentials"] == [] and response.json()["delete"] == []

    def test_renews_within_seven_days_and_leaves_the_old_one_to_expire(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        Credential.objects.filter(jti=first["student"]).update(
            expires_at=timezone.now() + timedelta(days=3)
        )

        response = enrolled.sync(held=list(first.values()))

        assert set(ids(response)) == {"student"}
        assert response.json()["delete"] == [first["student"]]
        assert reason_of(first["student"]) is None  # not revoked
        assert ids(response, "active")["residence"] == first["residence"]

    def test_data_change_revokes_and_reissues_that_slot_only(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        ResidentialInformation.objects.filter(person__user_id="ciw-demo-aarav").update(
            room_number="B-999"
        )

        response = enrolled.sync(held=list(first.values()))

        assert set(ids(response)) == {"residence"}
        assert reason_of(first["residence"]) == Reason.DATA_CHANGED
        assert reason_of(first["student"]) is None
        assert response.json()["delete"] == [first["residence"]]
        _, claims = verify_received(
            response.json()["credentials"][0]["sd_jwt"], enrolled.device_key
        )
        assert claims["room_number"] == "B-999"
        assert enrolled.sync().status_code == 200  # session kept

    def test_leaving_the_hostel_revokes_only_residence(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        ResidentialInformation.objects.filter(person__user_id="ciw-demo-aarav").delete()

        response = enrolled.sync(held=list(first.values()))

        assert response.json()["credentials"] == []
        assert reason_of(first["residence"]) == Reason.NO_LONGER_ELIGIBLE
        assert set(ids(response, "active")) == {"student"}
        assert enrolled.sync().status_code == 200  # session kept

    def test_graduating_revokes_everything_and_ends_sessions(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        Role.objects.filter(person__user_id="ciw-demo-aarav").update(
            active_status="HAS_BEEN_ACTIVE"
        )

        response = enrolled.sync(held=list(first.values()))

        assert response.status_code == 200
        assert response.json()["active"] == []
        assert sorted(response.json()["delete"]) == sorted(first.values())
        assert {reason_of(j) for j in first.values()} == {Reason.NO_LONGER_ELIGIBLE}
        assert not WalletSession.objects.filter(revoked_at__isnull=True).exists()
        assert enrolled.sync().status_code == 401

    def test_a_lost_credential_is_issued_again(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        response = enrolled.sync(held=[first["student"]])  # lost residence

        assert set(ids(response)) == {"residence"}
        assert reason_of(first["residence"]) is None

    def test_data_source_outage_changes_nothing(self, enrolled, monkeypatch):
        enrolled.sync(held=[])

        def broken():
            raise ConnectionError("Channel i is down")

        monkeypatch.setattr("issuer.issuance.service.get_data_source", broken)
        response = enrolled.sync(held=[])

        assert response.status_code == 503
        assert response.json()["error"] == "data_source_unavailable"
        assert not CredentialRevocation.objects.exists()


class TestDeviceRevocation:
    def test_revoking_the_device_revokes_credentials_and_sessions(
        self, enrolled, settings
    ):
        first = ids(enrolled.sync(held=[]))
        enrollment = HolderKeyEnrollment.objects.get()

        assert revoke_device(enrollment, "lost phone") == 2

        assert {reason_of(j) for j in first.values()} == {Reason.DEVICE_REVOKED}
        assert enrolled.sync().status_code == 401
        enrolled.sign_in("ciw-demo-aarav")
        assert enrolled.sync().json()["error"] == "device_not_enrolled"

        new_key = enrolled.enrol_device(settings.ISSUER_ID)
        response = enrolled.sync(held=[])
        assert set(ids(response)) == {"student", "residence"}
        for item in response.json()["credentials"]:
            verify_received(item["sd_jwt"], new_key)


class TestMe:
    def test_reports_device_and_credential_states(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        me = enrolled.api("get", "/api/me").json()
        assert me["subject"] == "ciw-demo-aarav"
        assert me["device"]["status"] == "active"
        assert {c["status"] for c in me["credentials"]} == {"valid"}

        Credential.objects.filter(jti=first["student"]).update(
            expires_at=timezone.now() + timedelta(days=2)
        )
        Credential.objects.filter(jti=first["residence"]).update(
            expires_at=timezone.now() - timedelta(minutes=1)
        )
        states = {
            c["slot"]: c["status"]
            for c in enrolled.api("get", "/api/me").json()["credentials"]
        }
        assert states == {"student": "expiring_soon", "residence": "expired"}

        CredentialRevocation.objects.create(
            credential=Credential.objects.get(jti=first["student"]), reason=Reason.ADMIN
        )
        states = {
            c["slot"]: c["status"]
            for c in enrolled.api("get", "/api/me").json()["credentials"]
        }
        assert states["student"] == "revoked"


class TestDailyEligibilityCheck:
    def test_revokes_for_people_who_never_sync(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        Role.objects.filter(person__user_id="ciw-demo-aarav").update(
            active_status="HAS_BEEN_ACTIVE"
        )

        result = refresh_eligibility()

        assert result == {"people": 1, "revoked": 2, "skipped": 0}
        assert {reason_of(j) for j in first.values()} == {Reason.NO_LONGER_ELIGIBLE}

    def test_revokes_changed_data_but_never_issues(self, enrolled):
        first = ids(enrolled.sync(held=[]))
        ResidentialInformation.objects.filter(person__user_id="ciw-demo-aarav").update(
            room_number="C-1"
        )

        refresh_eligibility()

        assert reason_of(first["residence"]) == Reason.DATA_CHANGED
        assert Credential.objects.count() == 2  # nothing new issued

    def test_skips_people_when_the_data_source_is_down(self, enrolled, monkeypatch):
        enrolled.sync(held=[])

        def broken():
            raise ConnectionError("down")

        monkeypatch.setattr("issuer.issuance.service.get_data_source", broken)
        assert refresh_eligibility() == {"people": 1, "revoked": 0, "skipped": 1}
        assert not CredentialRevocation.objects.exists()


class TestAdminActions:
    def test_admin_can_revoke_a_credential(self, enrolled, admin_client):
        first = ids(enrolled.sync(held=[]))
        credential = Credential.objects.get(jti=first["student"])

        admin_client.post(
            "/admin/issuance/credential/",
            {"action": "revoke_selected", "_selected_action": [credential.pk]},
        )

        assert reason_of(first["student"]) == Reason.ADMIN
        assert (
            Credential.objects.get(jti=first["student"]).revocation.revoked_by
            == "admin:admin"
        )
        assert reason_of(first["residence"]) is None

    def test_admin_device_revocation_revokes_credentials_and_sessions(
        self, enrolled, admin_client
    ):
        first = ids(enrolled.sync(held=[]))
        device = HolderKeyEnrollment.objects.get()

        admin_client.post(
            "/admin/devices/holderkeyenrollment/",
            {"action": "revoke_devices", "_selected_action": [device.pk]},
        )

        assert {reason_of(j) for j in first.values()} == {Reason.DEVICE_REVOKED}
        assert enrolled.sync().status_code == 401


def test_first_issuance_creates_the_single_status_list(enrolled, settings):
    enrolled.sync(held=[])
    status_list = StatusList.objects.get()
    assert status_list.size == 2**20
    assert status_list.uri == f"{settings.ISSUER_ID}/status/{status_list.pk}"
