import json
from dataclasses import replace

import pytest

from issuer.datasource import demo_data
from issuer.datasource.base import (
    PersonAttributes,
    ResidenceRecord,
    RoleRecord,
    StaffRecord,
    StudentRecord,
)
from issuer.issuance.claim_rules import (
    ClaimValueError,
    CredentialType,
    photo_hash,
    validate_claim_value,
)
from issuer.issuance.claims import credentials_for
from issuer.jose import b64url_decode

from .conftest import read_vector, read_vector_json

PHOTO = b"photo-bytes"
STUDENT = StudentRecord("23114001", "B.Tech", "CSE", "CSE", 3)
FACULTY = StaffRecord("FacultyMember", "CSE", "Professor")
STAFF = StaffRecord("NonTeachingStaff", "DOSW", "Warden")
RESIDENCE = ResidenceRecord("Rajendra Bhawan", "A-101")


def person(roles=(), **fields) -> PersonAttributes:
    return PersonAttributes(
        subject="s",
        full_name="Test Person",
        roles=tuple(RoleRecord(r, s) for r, s in roles),
        photo=PHOTO,
        **fields,
    )


def slots(attributes) -> list[str]:
    return [draft.slot for draft in credentials_for(attributes)]


EXPECTED_DEMO_SLOTS = {
    "ciw-demo-aarav": ["student", "residence"],
    "ciw-demo-diya": ["student", "residence"],
    "ciw-demo-kabir": ["student", "residence"],
    "ciw-demo-ishita": ["student"],
    "ciw-demo-meera": ["facultyStaff:FacultyMember"],
    "ciw-demo-anil": [
        "facultyStaff:FacultyMember",
        "facultyStaff:NonTeachingStaff",
    ],
    "ciw-demo-ravi": ["facultyStaff:NonTeachingStaff", "residence"],
    "ciw-demo-rohan": [],
    "ciw-demo-guest": [],
}


@pytest.mark.parametrize("demo", demo_data.DEMO_PEOPLE, ids=lambda d: d.user_id)
def test_demo_people_get_the_expected_credentials(demo):
    assert slots(demo.to_attributes(PHOTO)) == EXPECTED_DEMO_SLOTS[demo.user_id]


class TestEligibility:
    def test_student_claims_come_from_the_student_record(self):
        (draft,) = credentials_for(person([("Student", "IS_ACTIVE")], student=STUDENT))
        assert draft.credential_type is CredentialType.STUDENT
        assert draft.claims == {
            "role": "Student",
            "degree": "B.Tech",
            "branch": "CSE",
            "department": "CSE",
            "current_year": 3,
            "enrolment_number": "23114001",
            "photo_hash": photo_hash(PHOTO),
        }

    def test_student_and_faculty_roles_give_both_credentials(self):
        attributes = person(
            [("Student", "IS_ACTIVE"), ("FacultyMember", "IS_ACTIVE")],
            student=STUDENT,
            staff=(FACULTY,),
        )
        assert slots(attributes) == ["student", "facultyStaff:FacultyMember"]

    def test_faculty_and_staff_roles_give_two_faculty_staff_credentials(self):
        attributes = person(
            [("FacultyMember", "IS_ACTIVE"), ("NonTeachingStaff", "IS_ACTIVE")],
            staff=(FACULTY, STAFF),
        )
        drafts = credentials_for(attributes)
        assert [d.claims["role"] for d in drafts] == [
            "FacultyMember",
            "NonTeachingStaff",
        ]
        assert [d.claims["designation"] for d in drafts] == ["Professor", "Warden"]

    @pytest.mark.parametrize("status", ["HAS_BEEN_ACTIVE", "WILL_BE_ACTIVE"])
    def test_inactive_roles_give_nothing_including_residence(self, status):
        attributes = person([("Student", status)], student=STUDENT, residence=RESIDENCE)
        assert slots(attributes) == []

    def test_a_role_without_its_record_gives_nothing(self):
        assert slots(person([("Student", "IS_ACTIVE")])) == []
        assert slots(person([("FacultyMember", "IS_ACTIVE")], staff=(STAFF,))) == []

    def test_a_record_without_its_role_gives_nothing(self):
        assert slots(person(student=STUDENT, residence=RESIDENCE)) == []

    def test_residence_needs_a_student_or_staff_credential(self):
        assert slots(person([("Guest", "IS_ACTIVE")], residence=RESIDENCE)) == []
        assert slots(
            person(
                [("NonTeachingStaff", "IS_ACTIVE")], staff=(STAFF,), residence=RESIDENCE
            )
        ) == ["facultyStaff:NonTeachingStaff", "residence"]

    def test_photo_hash_is_omitted_without_a_photo(self):
        attributes = replace(
            person([("Student", "IS_ACTIVE")], student=STUDENT), photo=None
        )
        (draft,) = credentials_for(attributes)
        assert "photo_hash" not in draft.claims

    def test_invalid_source_data_is_rejected_loudly(self):
        bad = replace(STUDENT, current_year=7)
        with pytest.raises(ClaimValueError):
            credentials_for(person([("Student", "IS_ACTIVE")], student=bad))


class TestClaimRulesMatchDart:
    """The Python rules must accept and reject exactly what Dart does."""

    def test_accept_every_claim_in_the_dart_vectors(self):
        for credential in read_vector_json("metadata.json")["credentials"]:
            compact = read_vector(credential["file"])
            credential_type = CredentialType(credential["credential_type"])
            for encoded in compact.split("~")[1:-1]:
                _, name, value = json.loads(b64url_decode(encoded))
                validate_claim_value(credential_type, name, value)

    @pytest.mark.parametrize(
        ("credential_type", "name", "value"),
        [
            (CredentialType.STUDENT, "role", "Faculty"),
            (CredentialType.FACULTY_STAFF, "role", "Student"),
            (CredentialType.STUDENT, "current_year", "3"),
            (CredentialType.STUDENT, "current_year", 0),
            (CredentialType.STUDENT, "current_year", 7),
            (CredentialType.STUDENT, "current_year", 2.5),
            (CredentialType.STUDENT, "current_year", True),
            (CredentialType.STUDENT, "photo_hash", "A" * 42),
            (CredentialType.STUDENT, "photo_hash", "A" * 44),
            (CredentialType.STUDENT, "photo_hash", "A" * 42 + "+"),
            (CredentialType.RESIDENCE, "hostel_name", ""),
            (CredentialType.RESIDENCE, "hostel_name", "   "),
            (CredentialType.RESIDENCE, "hostel_name", 42),
            (CredentialType.RESIDENCE, "role", "Student"),
        ],
    )
    def test_reject_the_same_invalid_values_as_dart(self, credential_type, name, value):
        with pytest.raises(ClaimValueError):
            validate_claim_value(credential_type, name, value)
