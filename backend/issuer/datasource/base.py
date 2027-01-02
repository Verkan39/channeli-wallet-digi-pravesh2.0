"""The data-source interface the issuer depends on.

A data source returns a `PersonAttributes` snapshot: everything the issuer
needs about one person, in plain values. Eligibility, claim mapping, and
issuance only ever see this snapshot, so switching from seeded data to
Channel i OAuth changes nothing downstream.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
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
    # What the person signs in to Channel i with, for display only (the
    # subject is Channel i's internal numeric ID). Never part of a credential.
    username: str = ""
    # The original display-picture file bytes, exactly as the photo source
    # returns them; `photo_hash` is computed over these bytes.
    photo: bytes | None = field(default=None, repr=False)

    @property
    def active_roles(self) -> frozenset[str]:
        return frozenset(r.role for r in self.roles if r.is_active)


class SignInRequired(Exception):
    """The person's data can only be read again after they sign in."""


class SourceUnavailable(Exception):
    """The data could not be read right now; nothing about the person changed."""


class DataSource(Protocol):
    def get_person(self, subject: str) -> PersonAttributes | None:
        """Returns the person's attributes, or None if they are unknown.

        Never contacts an outside service: for Channel i this is the snapshot
        from the last read."""
        ...

    def list_subjects(self) -> list[tuple[str, str]]:
        """Returns (subject, full name) pairs, for development sign-in."""
        ...

    def is_fresh(self, subject: str, now: datetime) -> bool:
        """Whether credentials may be issued from `get_person` right now."""
        ...

    def refresh(self, subject: str, now: datetime) -> None:
        """Makes the data fresh if it is not. Call outside any transaction.
        Raises SignInRequired or SourceUnavailable."""
        ...

    def sign_in_required(self, subject: str) -> bool:
        """Whether the person must sign in again before the next renewal."""
        ...


_DATA_SOURCES = {
    "seeded": "issuer.datasource.seeded.SeededDataSource",
    "channeli": "issuer.datasource.channeli.ChanneliDataSource",
}


def get_data_source() -> DataSource:
    """Builds the data source selected by the DATA_SOURCE setting."""
    name = settings.DATA_SOURCE
    try:
        return import_string(_DATA_SOURCES[name])()
    except KeyError as exc:
        raise ImproperlyConfigured(f"Unknown DATA_SOURCE {name!r}.") from exc
