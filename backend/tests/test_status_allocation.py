import logging
import uuid
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import IntegrityError, transaction
from django.utils import timezone

from issuer.devices.models import HolderKeyEnrollment
from issuer.identity.models import Person
from issuer.issuance.claim_rules import CredentialType
from issuer.issuance.claims import CredentialDraft
from issuer.issuance.claims_mac import claims_mac
from issuer.issuance.models import Credential, CredentialRevocation
from issuer.jose import jwk_thumbprint, public_jwk
from issuer.signing.models import IssuerSigningKey
from issuer.status.allocation import (
    StatusListFull,
    current_status_list,
    random_free_index,
    release_expired_slots,
)
from issuer.status.models import StatusList

pytestmark = pytest.mark.django_db


@pytest.fixture
def make_credential(issuer_key):
    person = Person.objects.create(channel_i_subject="allocation-test")
    jwk = public_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())
    enrollment = HolderKeyEnrollment.objects.create(
        person=person,
        platform="android",
        public_jwk=jwk,
        key_thumbprint=jwk_thumbprint(jwk),
    )
    key = IssuerSigningKey.objects.get(state="active")

    def make(status_list, index, *, expires_in=timedelta(days=30)):
        now = timezone.now()
        return Credential.objects.create(
            jti=str(uuid.uuid4()),
            person=person,
            enrollment=enrollment,
            slot="student",
            credential_type="student",
            issuer_key=key,
            issued_at=now - timedelta(days=1),
            expires_at=now + expires_in,
            status_list=status_list,
            status_list_index=index,
            claims_mac="0" * 64,
        )

    return make


def small_list(size: int) -> StatusList:
    return StatusList.objects.create(
        uri=f"https://issuer.example/status/t{size}", size=size
    )


class TestAllocation:
    def test_indexes_are_random_and_never_collide(self, make_credential):
        status_list = small_list(64)
        indexes = []
        for _ in range(40):
            index = random_free_index(status_list)
            make_credential(status_list, index)
            indexes.append(index)
        assert len(set(indexes)) == 40
        assert indexes != sorted(indexes)  # not handed out in order

    def test_picks_the_only_free_slot(self, make_credential):
        status_list = small_list(4)
        for index in (0, 1, 3):
            make_credential(status_list, index)
        assert random_free_index(status_list) == 2

    def test_a_full_list_raises(self, make_credential):
        status_list = small_list(2)
        make_credential(status_list, 0)
        make_credential(status_list, 1)
        with pytest.raises(StatusListFull):
            random_free_index(status_list)

    def test_the_database_refuses_two_holders_of_one_slot(self, make_credential):
        status_list = small_list(8)
        make_credential(status_list, 5)
        with pytest.raises(IntegrityError), transaction.atomic():
            make_credential(status_list, 5)


class TestSlotReuse:
    def test_slots_are_released_seven_days_after_expiry(self, make_credential):
        status_list = small_list(8)
        old = make_credential(status_list, 1, expires_in=-timedelta(days=8))
        recent = make_credential(status_list, 2, expires_in=-timedelta(days=6))

        assert release_expired_slots(timezone.now()) == 1

        old.refresh_from_db()
        recent.refresh_from_db()
        assert old.slot_released and not recent.slot_released
        make_credential(status_list, 1)  # the released slot can be reused
        with pytest.raises(IntegrityError), transaction.atomic():
            make_credential(status_list, 2)  # still held

    def test_revoked_credentials_keep_their_slot_until_released(self, make_credential):
        status_list = small_list(8)
        revoked = make_credential(status_list, 3, expires_in=timedelta(days=10))
        CredentialRevocation.objects.create(credential=revoked, reason="admin")

        release_expired_slots(timezone.now())

        revoked.refresh_from_db()
        assert not revoked.slot_released
        with pytest.raises(IntegrityError), transaction.atomic():
            make_credential(status_list, 3)  # still held, so still revoked


class TestListSelection:
    def test_creates_one_list_of_2_to_the_20_slots(self, settings):
        status_list = current_status_list()
        assert status_list.size == 2**20 == settings.STATUS_LIST_SIZE
        assert current_status_list() == status_list

    def test_warns_above_half_full(self, make_credential, settings, caplog):
        settings.STATUS_LIST_SIZE = 4
        status_list = current_status_list()
        for index in range(3):
            make_credential(status_list, index)
        settings.STATUS_LIST_MAX_FILL = 0.9
        with caplog.at_level(logging.WARNING):
            assert current_status_list() == status_list
        assert "75% full" in caplog.text

    def test_starts_a_new_list_only_beyond_the_safety_limit(
        self, make_credential, settings
    ):
        settings.STATUS_LIST_SIZE = 5
        first = current_status_list()
        for index in range(4):
            make_credential(first, index)  # 80% held

        second = current_status_list()

        assert second != first
        assert second.uri.endswith(f"/status/{second.pk}")


class TestClaimsMac:
    DRAFT = CredentialDraft(
        CredentialType.RESIDENCE, {"hostel_name": "A", "room_number": "1"}
    )

    def test_is_stable_for_the_same_data(self):
        assert claims_mac(self.DRAFT) == claims_mac(
            CredentialDraft(
                CredentialType.RESIDENCE, {"room_number": "1", "hostel_name": "A"}
            )
        )

    def test_changes_when_a_value_changes(self):
        changed = CredentialDraft(
            CredentialType.RESIDENCE, {"hostel_name": "A", "room_number": "2"}
        )
        assert claims_mac(changed) != claims_mac(self.DRAFT)

    def test_depends_on_the_key(self, settings):
        derived = claims_mac(self.DRAFT)
        settings.CLAIMS_MAC_KEY = "explicit-production-key"
        assert claims_mac(self.DRAFT) != derived
        assert len(claims_mac(self.DRAFT)) == 64
