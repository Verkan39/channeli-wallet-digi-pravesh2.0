"""The data-source interface the issuer depends on.

A data source returns a `PersonAttributes` snapshot: everything the issuer
needs about one person, in plain values. Eligibility, claim mapping, and
issuance only ever see this snapshot, so switching from seeded data to
Channel i OAuth changes nothing downstream.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils.module_loading import import_string

ACTIVE = "IS_ACTIVE"


@dataclass(frozen=True)
class RoleRecord:
    role: str
    active_status: str

    @property
    def is_active(self) -> bool:
        return self.active_status == ACTIVE


@dataclass(frozen=True)
class StudentRecord:
    enrolment_number: str
    degree: str
    branch: str
    department: str
    current_year: int


@dataclass(frozen=True)
class StaffRecord:
    """A FacultyMember or NonTeachingStaff record."""

    role: str
    department: str
    designation: str


@dataclass(frozen=True)
class ResidenceRecord:
    hostel_name: str
    room_number: str


@dataclass(frozen=True)
class PersonAttributes:
    subject: str
    full_name: str
    roles: tuple[RoleRecord, ...] = ()
    student: StudentRecord | None = None
    staff: tuple[StaffRecord, ...] = ()
    residence: ResidenceRecord | None = None
    # The original display-picture file bytes, exactly as the photo source
    # returns them; `photo_hash` is computed over these bytes.
    photo: bytes | None = field(default=None, repr=False)

    @property
    def active_roles(self) -> frozenset[str]:
        return frozenset(r.role for r in self.roles if r.is_active)


class DataSource(Protocol):
    def get_person(self, subject: str) -> PersonAttributes | None:
        """Returns the person's attributes, or None if they are unknown."""
        ...

    def list_subjects(self) -> list[tuple[str, str]]:
        """Returns (subject, full name) pairs, for development sign-in."""
        ...


_DATA_SOURCES = {
    "seeded": "issuer.datasource.seeded.SeededDataSource",
}


def get_data_source() -> DataSource:
    """Builds the data source selected by the DATA_SOURCE setting."""
    name = settings.DATA_SOURCE
    if name == "channeli":
        raise NotImplementedError("The Channel i data source arrives later.")
    try:
        return import_string(_DATA_SOURCES[name])()
    except KeyError as exc:
        raise ImproperlyConfigured(f"Unknown DATA_SOURCE {name!r}.") from exc
