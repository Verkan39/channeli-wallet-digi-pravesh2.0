"""The fixed, fictional demo dataset used by `seed_demo` and backend vectors.

It covers the assignment's live gate test at Rajendra Bhawan: a resident, a
student from another hostel (visitor), faculty and staff, a person holding two
staff roles, a graduate who must receive nothing, and a guest.
"""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass, field

from PIL import Image, ImageDraw, ImageFont

from .base import (
    PersonAttributes,
    ResidenceRecord,
    RoleRecord,
    StaffRecord,
    StudentRecord,
)

DEPARTMENTS = {
    "CSE": "Computer Science and Engineering",
    "ECE": "Electronics and Communication Engineering",
    "PH": "Physics",
    "ME": "Mechanical and Industrial Engineering",
    "DOSW": "Dean of Students' Welfare",
}
# code: (name, graduation)
DEGREES = {
    "BTECH": ("B.Tech", "UG"),
    "MTECH": ("M.Tech", "PG"),
    "BSMS": ("BS-MS", "UG"),
    "IMT": ("Int. M.Tech", "UG"),
}
# code: (name, degree code, department code)
BRANCHES = {
    "BT-CSE": ("Computer Science and Engineering", "BTECH", "CSE"),
    "BT-ECE": ("Electronics and Communication Engineering", "BTECH", "ECE"),
    "MT-CSE": ("Computer Science and Engineering", "MTECH", "CSE"),
    "BSMS-PH": ("Physics", "BSMS", "PH"),
}
RESIDENCES = {
    "RJB": "Rajendra Bhawan",
    "GVB": "Govind Bhawan",
}


@dataclass(frozen=True)
class DemoStudent:
    enrolment_number: str
    branch: str  # branch code
    current_year: int


@dataclass(frozen=True)
class DemoStaff:
    department: str  # department code
    designation: str


@dataclass(frozen=True)
class DemoPerson:
    user_id: str
    full_name: str
    roles: dict[str, str]  # role name -> active status
    student: DemoStudent | None = None
    faculty: DemoStaff | None = None
    staff: DemoStaff | None = None
    residence: tuple[str, str] | None = None  # (residence code, room)
    description: str = field(default="", compare=False)

    def to_attributes(self, photo: bytes | None) -> PersonAttributes:
        """The attributes a data source would return for this person."""
        student = None
        if self.student:
            branch_name, degree_code, department_code = BRANCHES[self.student.branch]
            student = StudentRecord(
                enrolment_number=self.student.enrolment_number,
                degree=DEGREES[degree_code][0],
                branch=branch_name,
                department=DEPARTMENTS[department_code],
                current_year=self.student.current_year,
            )
        staff = tuple(
            StaffRecord(
                role=role,
                department=DEPARTMENTS[record.department],
                designation=record.designation,
            )
            for role, record in (
                ("FacultyMember", self.faculty),
                ("NonTeachingStaff", self.staff),
            )
            if record is not None
        )
        residence = None
        if self.residence:
            residence = ResidenceRecord(
                hostel_name=RESIDENCES[self.residence[0]],
                room_number=self.residence[1],
            )
        return PersonAttributes(
            subject=self.user_id,
            full_name=self.full_name,
            roles=tuple(
                RoleRecord(role=role, active_status=status)
                for role, status in self.roles.items()
            ),
            student=student,
            staff=staff,
            residence=residence,
            photo=photo,
        )


DEMO_PEOPLE: tuple[DemoPerson, ...] = (
    DemoPerson(
        user_id="ciw-demo-aarav",
        full_name="Aarav Sharma",
        roles={"Student": "IS_ACTIVE"},
        student=DemoStudent("23114001", "BT-CSE", 3),
        residence=("RJB", "A-101"),
        description="B.Tech CSE student, resident of Rajendra Bhawan.",
    ),
    DemoPerson(
        user_id="ciw-demo-diya",
        full_name="Diya Nair",
        roles={"Student": "IS_ACTIVE"},
        student=DemoStudent("24116012", "BT-ECE", 2),
        residence=("GVB", "G-214"),
        description="B.Tech ECE student from Govind Bhawan: a visitor at RJB.",
    ),
    DemoPerson(
        user_id="ciw-demo-kabir",
        full_name="Kabir Singh",
        roles={"Student": "IS_ACTIVE"},
        student=DemoStudent("25535003", "MT-CSE", 1),
        residence=("RJB", "B-012"),
        description="M.Tech CSE student, resident of Rajendra Bhawan.",
    ),
    DemoPerson(
        user_id="ciw-demo-ishita",
        full_name="Ishita Rao",
        roles={"Student": "IS_ACTIVE"},
        student=DemoStudent("22120007", "BSMS-PH", 4),
        description="BS-MS Physics student with no hostel: Student only.",
    ),
    DemoPerson(
        user_id="ciw-demo-meera",
        full_name="Meera Iyer",
        roles={"FacultyMember": "IS_ACTIVE"},
        faculty=DemoStaff("CSE", "Assistant Professor"),
        description="Faculty member: one Faculty/Staff credential.",
    ),
    DemoPerson(
        user_id="ciw-demo-anil",
        full_name="Anil Verma",
        roles={"FacultyMember": "IS_ACTIVE", "NonTeachingStaff": "IS_ACTIVE"},
        faculty=DemoStaff("ME", "Professor"),
        staff=DemoStaff("DOSW", "Chief Warden"),
        description="Holds two staff roles: two Faculty/Staff credentials.",
    ),
    DemoPerson(
        user_id="ciw-demo-ravi",
        full_name="Ravi Kumar",
        roles={"NonTeachingStaff": "IS_ACTIVE"},
        staff=DemoStaff("DOSW", "Caretaker"),
        residence=("RJB", "Staff-1"),
        description="Non-teaching staff living in Rajendra Bhawan.",
    ),
    DemoPerson(
        user_id="ciw-demo-rohan",
        full_name="Rohan Mehta",
        roles={"Student": "HAS_BEEN_ACTIVE"},
        student=DemoStudent("21114050", "BT-CSE", 4),
        residence=("GVB", "G-101"),
        description="Graduated: receives no credentials.",
    ),
    DemoPerson(
        user_id="ciw-demo-guest",
        full_name="Sara Thomas",
        roles={"Guest": "IS_ACTIVE"},
        description="Guest: no credential type applies.",
    ),
)


def avatar_png(person: DemoPerson, size: int = 256) -> bytes:
    """A generated display picture: the person's initials on a colour."""
    digest = hashlib.sha256(person.user_id.encode()).digest()
    background = (64 + digest[0] % 128, 64 + digest[1] % 128, 64 + digest[2] % 128)
    image = Image.new("RGB", (size, size), background)
    initials = "".join(part[0] for part in person.full_name.split()[:2]).upper()
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default(size=size // 3)
    draw.text((size / 2, size / 2), initials, fill="white", font=font, anchor="mm")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()
