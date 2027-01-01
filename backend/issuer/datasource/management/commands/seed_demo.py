from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand
from django.db import transaction

from issuer.datasource import demo_data
from issuer.datasource.models import (
    Branch,
    Degree,
    Department,
    FacultyMember,
    NonTeachingStaff,
    Person,
    Residence,
    ResidentialInformation,
    Role,
    Student,
)


class Command(BaseCommand):
    help = (
        "Load the fictional demo dataset into the seeded Channel i tables. Safe "
        "to run repeatedly; --reset deletes all seeded data first."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--reset",
            action="store_true",
            help="Delete all seeded people and reference data before loading.",
        )

    @transaction.atomic
    def handle(self, *args, reset: bool, **options) -> None:
        if reset:
            for person in Person.objects.all():
                person.display_picture.delete(save=False)
            Person.objects.all().delete()
            Branch.objects.all().delete()
            for model in (Degree, Department, Residence):
                model.objects.all().delete()

        departments = {
            code: Department.objects.update_or_create(
                code=code, defaults={"name": name}
            )[0]
            for code, name in demo_data.DEPARTMENTS.items()
        }
        degrees = {
            code: Degree.objects.update_or_create(
                code=code, defaults={"name": name, "graduation": graduation}
            )[0]
            for code, (name, graduation) in demo_data.DEGREES.items()
        }
        branches = {
            code: Branch.objects.update_or_create(
                code=code,
                defaults={
                    "name": name,
                    "degree": degrees[degree],
                    "department": departments[department],
                },
            )[0]
            for code, (name, degree, department) in demo_data.BRANCHES.items()
        }
        residences = {
            code: Residence.objects.update_or_create(
                code=code, defaults={"name": name}
            )[0]
            for code, name in demo_data.RESIDENCES.items()
        }

        for demo in demo_data.DEMO_PEOPLE:
            person, _ = Person.objects.update_or_create(
                user_id=demo.user_id, defaults={"full_name": demo.full_name}
            )
            # Keep an existing picture: replacing it would change photo_hash.
            if not person.display_picture:
                person.display_picture.save(
                    f"{demo.user_id}.png",
                    ContentFile(demo_data.avatar_png(demo)),
                    save=True,
                )

            person.roles.exclude(role__in=list(demo.roles)).delete()
            for role, status in demo.roles.items():
                Role.objects.update_or_create(
                    person=person, role=role, defaults={"active_status": status}
                )

            _sync_one_to_one(
                Student,
                person,
                demo.student
                and {
                    "enrolment_number": demo.student.enrolment_number,
                    "branch": branches[demo.student.branch],
                    "current_year": demo.student.current_year,
                },
            )
            _sync_one_to_one(
                FacultyMember,
                person,
                demo.faculty
                and {
                    "department": departments[demo.faculty.department],
                    "designation": demo.faculty.designation,
                },
            )
            _sync_one_to_one(
                NonTeachingStaff,
                person,
                demo.staff
                and {
                    "department": departments[demo.staff.department],
                    "designation": demo.staff.designation,
                },
            )
            _sync_one_to_one(
                ResidentialInformation,
                person,
                demo.residence
                and {
                    "residence": residences[demo.residence[0]],
                    "room_number": demo.residence[1],
                },
            )

        self.stdout.write(
            self.style.SUCCESS(f"Seeded {len(demo_data.DEMO_PEOPLE)} demo people:")
        )
        for demo in demo_data.DEMO_PEOPLE:
            self.stdout.write(f"  {demo.user_id:<18} {demo.description}")


def _sync_one_to_one(model, person: Person, values: dict | None) -> None:
    if values:
        model.objects.update_or_create(person=person, defaults=values)
    else:
        model.objects.filter(person=person).delete()
