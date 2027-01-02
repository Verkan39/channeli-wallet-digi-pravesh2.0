import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import IntegrityError, transaction

from issuer.devices.models import HolderKeyEnrollment
from issuer.devices.proof import EnrolmentProofError, verify_enrolment_proof
from issuer.identity.models import Person
from issuer.jose import jwk_thumbprint, public_jwk

from .attestation_fixtures import build_chain, with_facts
from .conftest import read_vector, read_vector_json
from .wallet_client import FakeWallet, enrolment_proof

pytestmark = pytest.mark.django_db


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def challenge(wallet) -> str:
    response = wallet.api("post", "/api/devices/challenge", {})
    assert response.status_code == 200, response.content
    assert response["Cache-Control"] == "no-store"
    return response.json()["nonce"]


def enrol(
    wallet,
    settings,
    key,
    *,
    nonce=None,
    root=None,
    facts=None,
    platform="android",
    **proof_args,
):
    nonce = nonce or challenge(wallet)
    body = {
        "proof": enrolment_proof(
            key, audience=settings.ISSUER_ID, nonce=nonce, **proof_args
        ),
        "platform": platform,
    }
    if root is not None:
        chain, _ = build_chain(root, key, nonce.encode(), facts)
        body["attestation_chain"] = chain
    return wallet.api("post", "/api/devices/enrol", body)


@pytest.fixture
def signed_in(wallet):
    wallet.sign_in("ciw-demo-aarav")
    return wallet


class TestEnrolment:
    def test_full_flow_with_attestation(self, signed_in, settings, attestation_root):
        key = new_key()
        response = enrol(signed_in, settings, key, root=attestation_root)

        assert response.status_code == 201, response.content
        device = response.json()
        assert device["status"] == "active"
        assert device["key_thumbprint"] == jwk_thumbprint(public_jwk(key.public_key()))
        assert device["attestation"] == {
            "verified": True,
            "security_level": "trusted_environment",
            "user_auth_per_use": True,
            "app_verified": True,
            "problems": [],
        }
        stored = HolderKeyEnrollment.objects.get()
        assert stored.person.channel_i_subject == "ciw-demo-aarav"
        assert stored.public_jwk == public_jwk(key.public_key())
        assert len(stored.attestation_chain) == 3

        listed = signed_in.api("get", "/api/devices").json()["devices"]
        assert [d["id"] for d in listed] == [device["id"]]

    def test_record_policy_enrols_without_attestation(self, signed_in, settings):
        response = enrol(signed_in, settings, new_key())

        assert response.status_code == 201
        attestation = response.json()["attestation"]
        assert attestation["verified"] is False
        assert attestation["security_level"] == "unknown"
        assert attestation["problems"] == ["no_attestation_chain"]

    def test_ios_is_recorded_as_not_attested(self, signed_in, settings):
        response = enrol(signed_in, settings, new_key(), platform="ios")
        assert response.status_code == 201
        assert response.json()["attestation"]["problems"] == ["ios_not_attested"]


class TestRequireHardwarePolicy:
    def test_refuses_devices_without_hardware_attestation(self, signed_in, settings):
        settings.ATTESTATION_POLICY = "require_hardware"
        response = enrol(signed_in, settings, new_key())

        assert response.status_code == 403
        assert response.json()["error"] == "attestation_insufficient"
        assert response.json()["problems"] == ["no_attestation_chain"]
        assert not HolderKeyEnrollment.objects.exists()

    def test_refuses_keys_usable_without_per_use_authentication(
        self, signed_in, settings, attestation_root
    ):
        settings.ATTESTATION_POLICY = "require_hardware"
        response = enrol(
            signed_in,
            settings,
            new_key(),
            root=attestation_root,
            facts=with_facts(auth_timeout=300),
        )
        assert response.status_code == 403
        assert "auth_not_per_use" in response.json()["problems"]

    def test_accepts_a_genuine_hardware_key(
        self, signed_in, settings, attestation_root
    ):
        settings.ATTESTATION_POLICY = "require_hardware"
        response = enrol(signed_in, settings, new_key(), root=attestation_root)
        assert response.status_code == 201


class TestProofChecks:
    def reason(self, response) -> str:
        assert response.status_code == 400, response.content
        assert response.json()["error"] == "invalid_enrolment_proof"
        return response.json()["reason"]

    def test_a_proof_cannot_be_replayed(self, signed_in, settings):
        key, nonce = new_key(), challenge(signed_in)
        assert enrol(signed_in, settings, key, nonce=nonce).status_code == 201
        assert (
            self.reason(enrol(signed_in, settings, new_key(), nonce=nonce))
            == "wrong_nonce"
        )

    def test_a_failed_attempt_uses_up_the_challenge(self, signed_in, settings):
        nonce = challenge(signed_in)
        bad = enrol(
            signed_in, settings, new_key(), nonce=nonce, payload={"aud": "https://x"}
        )
        assert self.reason(bad) == "wrong_audience"
        assert (
            self.reason(enrol(signed_in, settings, new_key(), nonce=nonce))
            == "wrong_nonce"
        )

    def test_a_challenge_belongs_to_one_session(self, client, signed_in, settings):
        nonce = challenge(signed_in)
        other = FakeWallet(client)
        other.sign_in("ciw-demo-diya")
        assert (
            self.reason(enrol(other, settings, new_key(), nonce=nonce)) == "wrong_nonce"
        )

    def test_no_challenge_requested(self, signed_in, settings):
        assert (
            self.reason(enrol(signed_in, settings, new_key(), nonce="made-up"))
            == "wrong_nonce"
        )

    @pytest.mark.parametrize(
        ("proof_args", "reason"),
        [
            ({"payload": {"aud": "https://other.example"}}, "wrong_audience"),
            ({"iat": 1}, "stale_proof"),
            ({"header": {"typ": "JWT"}}, "wrong_type"),
            ({"payload": {"nonce": 42}}, "malformed"),
        ],
    )
    def test_invalid_proofs(self, signed_in, settings, proof_args, reason):
        assert (
            self.reason(enrol(signed_in, settings, new_key(), **proof_args)) == reason
        )

    def test_private_key_in_header(self, signed_in, settings):
        key = new_key()
        jwk = {**public_jwk(key.public_key()), "d": "c2VjcmV0"}
        response = enrol(signed_in, settings, key, header={"jwk": jwk})
        assert self.reason(response) == "invalid_key"

    def test_header_key_must_have_signed(self, signed_in, settings):
        key, other = new_key(), new_key()
        response = enrol(
            signed_in, settings, key, header={"jwk": public_jwk(other.public_key())}
        )
        assert self.reason(response) == "bad_signature"


class TestOneDevicePerPerson:
    def test_a_second_device_is_refused_until_the_first_is_revoked(
        self, signed_in, settings
    ):
        assert enrol(signed_in, settings, new_key()).status_code == 201

        refused = enrol(signed_in, settings, new_key())
        assert refused.status_code == 409
        assert refused.json()["error"] == "device_already_enrolled"

        HolderKeyEnrollment.objects.get().revoke("lost phone")
        assert enrol(signed_in, settings, new_key()).status_code == 201

    def test_retrying_with_the_same_key_returns_the_enrolment(
        self, signed_in, settings
    ):
        key = new_key()
        first = enrol(signed_in, settings, key)
        again = enrol(signed_in, settings, key)
        assert again.status_code == 200
        assert again.json()["id"] == first.json()["id"]

    def test_a_key_cannot_be_enrolled_by_someone_else(
        self, client, signed_in, settings
    ):
        key = new_key()
        assert enrol(signed_in, settings, key).status_code == 201
        other = FakeWallet(client)
        other.sign_in("ciw-demo-diya")
        response = enrol(other, settings, key)
        assert response.status_code == 409
        assert response.json()["error"] == "key_already_registered"

    def test_a_revoked_key_can_never_be_enrolled_again(self, signed_in, settings):
        key = new_key()
        enrol(signed_in, settings, key)
        HolderKeyEnrollment.objects.get().revoke("lost phone")
        response = enrol(signed_in, settings, key)
        assert response.json()["error"] == "key_already_registered"

    def test_database_allows_one_active_device(self, seeded):
        person = Person.objects.create(channel_i_subject="p")

        def make():
            jwk = public_jwk(new_key().public_key())
            return HolderKeyEnrollment.objects.create(
                person=person,
                platform="android",
                public_jwk=jwk,
                key_thumbprint=jwk_thumbprint(jwk),
            )

        make()
        with pytest.raises(IntegrityError), transaction.atomic():
            make()


class TestApiBasics:
    def test_requires_a_wallet_session(self, client, db):
        assert client.post("/api/devices/challenge").status_code == 401
        assert client.get("/api/devices").status_code == 401

    def test_rejects_an_unknown_platform(self, signed_in, settings):
        response = enrol(signed_in, settings, new_key(), platform="windows")
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"


class TestDartEnrolmentVectors:
    """Python accepts the Dart-built proof and rejects each invalid one with
    the reason the shared manifest expects."""

    MANIFEST = read_vector_json("enrolment/manifest.json")

    def check(self, relative):
        from datetime import datetime

        return verify_enrolment_proof(
            read_vector(relative),
            audience=self.MANIFEST["audience"],
            nonce=self.MANIFEST["nonce"],
            now=datetime.fromisoformat(self.MANIFEST["verification_time"]),
            iat_skew_seconds=self.MANIFEST["iat_skew_seconds"],
        )

    def test_valid_proof(self):
        verified = self.check(self.MANIFEST["valid"])
        device = read_vector_json("keys/device_public_jwk.json")
        assert verified.thumbprint == jwk_thumbprint(device)

    @pytest.mark.parametrize("case", MANIFEST["invalid"], ids=lambda c: c["name"])
    def test_invalid_proofs(self, case):
        with pytest.raises(EnrolmentProofError) as error:
            self.check(case["file"])
        assert error.value.code == case["expected_error"]


class TestPolicyConfiguration:
    def test_unknown_policy_is_an_error(self, settings):
        from issuer.devices.checks import attestation_policy

        settings.ATTESTATION_POLICY = "require_hardwar"
        assert [e.id for e in attestation_policy(None)] == ["devices.E001"]
        settings.ATTESTATION_POLICY = "require_hardware"
        assert attestation_policy(None) == []

    def test_record_in_production_is_warned_about(self, settings):
        from issuer.devices.checks import attestation_policy_in_production

        settings.DEBUG, settings.ATTESTATION_POLICY = False, "record"
        assert [w.id for w in attestation_policy_in_production(None)] == [
            "devices.W001"
        ]
        settings.DEBUG = True
        assert attestation_policy_in_production(None) == []
