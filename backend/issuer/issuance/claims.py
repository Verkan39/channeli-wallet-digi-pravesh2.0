"""Which credentials a person gets, and with which claims.

Pure functions over `PersonAttributes`; no database access.

Eligibility rules (see the proposal's decisions):

- Student: an active Student role and a student record.
- Faculty/Staff: one credential per active FacultyMember or NonTeachingStaff
  role that has its record. A person with both roles gets two credentials.
- Residence: a residence record and at least one Student or Faculty/Staff
  credential, so a graduate's or former employee's residence also stops.
- Every other role (for example Guest) gets nothing.
"""

from __future__ import annotations

from dataclasses import dataclass

from issuer.datasource.base import PersonAttributes

from .claim_rules import CLAIM_NAMES, CredentialType, photo_hash, validate_claim_value


@dataclass(frozen=True)
class CredentialDraft:
    """A credential to issue: its type and claim values, before signing."""

    credential_type: CredentialType
    claims: dict[str, object]

    @property
    def slot(self) -> str:
        """Identifies which of a person's credentials this is, so a renewal
        replaces the right one: `student`, `residence`, or
        `facultyStaff:<role>`."""
        if self.credential_type is CredentialType.FACULTY_STAFF:
            return f"{self.credential_type}:{self.claims['role']}"
        return str(self.credential_type)


def credentials_for(person: PersonAttributes) -> list[CredentialDraft]:
    """Returns the credentials this person is currently eligible for."""
    active = person.active_roles
    photo = {"photo_hash": photo_hash(person.photo)} if person.photo else {}
    drafts: list[CredentialDraft] = []

    if "Student" in active and person.student:
        s = person.student
        drafts.append(
            _draft(
                CredentialType.STUDENT,
                {
                    "role": "Student",
                    "degree": s.degree,
                    "branch": s.branch,
                    "department": s.department,
                    "current_year": s.current_year,
                    "enrolment_number": s.enrolment_number,
                    **photo,
                },
            )
        )

    for record in person.staff:
        if record.role in active:
            drafts.append(
                _draft(
                    CredentialType.FACULTY_STAFF,
                    {
                        "role": record.role,
                        "department": record.department,
                        "designation": record.designation,
                        **photo,
                    },
                )
            )

    if person.residence and drafts:
        drafts.append(
            _draft(
                CredentialType.RESIDENCE,
                {
                    "hostel_name": person.residence.hostel_name,
                    "room_number": person.residence.room_number,
                    **photo,
                },
            )
        )
    return drafts


def _draft(credential_type: CredentialType, claims: dict) -> CredentialDraft:
    for name, value in claims.items():
        validate_claim_value(credential_type, name, value)
    ordered = {
        name: claims[name] for name in CLAIM_NAMES[credential_type] if name in claims
    }
    return CredentialDraft(credential_type=credential_type, claims=ordered)
