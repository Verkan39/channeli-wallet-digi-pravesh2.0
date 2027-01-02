from datetime import datetime

from .base import (
    PersonAttributes,
    ResidenceRecord,
    RoleRecord,
    StaffRecord,
    StudentRecord,
)
from .models import Person


class SeededDataSource:
    """Reads person attributes from the seeded Channel i mirror tables."""

    def get_person(self, subject: str) -> PersonAttributes | None:
        person = (
            Person.objects.filter(user_id=subject)
            .select_related(
                "student__branch__degree",
                "student__branch__department",
                "facultymember__department",
                "nonteachingstaff__department",
                "residentialinformation__residence",
            )
            .prefetch_related("roles")
            .first()
        )
        if person is None:
            return None
        return PersonAttributes(
            subject=person.user_id,
            full_name=person.full_name,
            roles=tuple(
                RoleRecord(role=r.role, active_status=r.active_status)
                for r in person.roles.all()
            ),
            student=_student(person),
            staff=_staff(person),
            residence=_residence(person),
            photo=_photo(person),
        )

    def list_subjects(self) -> list[tuple[str, str]]:
        return list(Person.objects.values_list("user_id", "full_name"))

    # The seeded tables are local and always current.
    def is_fresh(self, subject: str, now: datetime) -> bool:
        return True

    def refresh(self, subject: str, now: datetime) -> None:
        return None

    def sign_in_required(self, subject: str) -> bool:
        return False


def _student(person: Person) -> StudentRecord | None:
    student = getattr(person, "student", None)
    if student is None:
        return None
    return StudentRecord(
        enrolment_number=student.enrolment_number,
        degree=student.branch.degree.name,
        branch=student.branch.name,
        department=student.branch.department.name,
        current_year=student.current_year,
    )


def _staff(person: Person) -> tuple[StaffRecord, ...]:
    records = []
    for attribute, role in (
        ("facultymember", "FacultyMember"),
        ("nonteachingstaff", "NonTeachingStaff"),
    ):
        record = getattr(person, attribute, None)
        if record is not None:
            records.append(
                StaffRecord(
                    role=role,
                    department=record.department.name,
                    designation=record.designation,
                )
            )
    return tuple(records)


def _residence(person: Person) -> ResidenceRecord | None:
    info = getattr(person, "residentialinformation", None)
    if info is None:
        return None
    return ResidenceRecord(
        hostel_name=info.residence.name, room_number=info.room_number
    )


def _photo(person: Person) -> bytes | None:
    if not person.display_picture:
        return None
    with person.display_picture.open("rb") as handle:
        return handle.read()
