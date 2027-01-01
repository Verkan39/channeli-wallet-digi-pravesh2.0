"""Seeded mirror of the Channel i kernel models the issuer needs.

Model and field names follow Channel i (Person, Student, FacultyMember,
Branch, Department, Residence, ...) so the real Channel i data source can later
produce exactly the same `PersonAttributes`. These tables exist only for
seeded mode; the rest of the issuer never reads them directly.
"""

from django.db import models


class Department(models.Model):
    code = models.CharField(max_length=16, unique=True)
    name = models.CharField(max_length=128)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class Degree(models.Model):
    class Graduation(models.TextChoices):
        UG = "UG", "Undergraduate"
        PG = "PG", "Postgraduate"

    code = models.CharField(max_length=16, unique=True)
    name = models.CharField(
        max_length=64, help_text='Degree name used as the claim, e.g. "B.Tech".'
    )
    graduation = models.CharField(max_length=2, choices=Graduation.choices)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class Branch(models.Model):
    code = models.CharField(max_length=16, unique=True)
    name = models.CharField(max_length=128)
    degree = models.ForeignKey(Degree, on_delete=models.PROTECT)
    department = models.ForeignKey(Department, on_delete=models.PROTECT)

    class Meta:
        ordering = ["name"]
        verbose_name_plural = "branches"

    def __str__(self) -> str:
        return f"{self.degree} {self.name}"


class Residence(models.Model):
    """A hostel (Bhawan)."""

    code = models.CharField(max_length=16, unique=True)
    name = models.CharField(max_length=128)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class Person(models.Model):
    user_id = models.CharField(
        max_length=64,
        unique=True,
        help_text="Stable Channel i account identifier (the OAuth subject).",
    )
    full_name = models.CharField(max_length=128)
    display_picture = models.ImageField(upload_to="seed/photos/", blank=True)

    class Meta:
        ordering = ["full_name"]
        verbose_name_plural = "people"

    def __str__(self) -> str:
        return f"{self.full_name} ({self.user_id})"


class ActiveStatus(models.TextChoices):
    """Mirrors Omniport's role status; value names to be confirmed."""

    IS_ACTIVE = "IS_ACTIVE", "Currently active"
    HAS_BEEN_ACTIVE = "HAS_BEEN_ACTIVE", "Was active (e.g. graduated)"
    WILL_BE_ACTIVE = "WILL_BE_ACTIVE", "Will be active"


class Role(models.Model):
    class Name(models.TextChoices):
        STUDENT = "Student", "Student"
        FACULTY_MEMBER = "FacultyMember", "Faculty member"
        NON_TEACHING_STAFF = "NonTeachingStaff", "Non-teaching staff"
        GUEST = "Guest", "Guest"

    person = models.ForeignKey(Person, on_delete=models.CASCADE, related_name="roles")
    role = models.CharField(max_length=32, choices=Name.choices)
    active_status = models.CharField(
        max_length=32, choices=ActiveStatus.choices, default=ActiveStatus.IS_ACTIVE
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["person", "role"], name="seed_role_unique_per_person"
            )
        ]

    def __str__(self) -> str:
        return f"{self.person.full_name}: {self.role} ({self.active_status})"


class Student(models.Model):
    person = models.OneToOneField(Person, on_delete=models.CASCADE)
    enrolment_number = models.CharField(max_length=32, unique=True)
    branch = models.ForeignKey(Branch, on_delete=models.PROTECT)
    current_year = models.PositiveSmallIntegerField()

    def __str__(self) -> str:
        return f"{self.person.full_name} ({self.enrolment_number})"


class FacultyMember(models.Model):
    person = models.OneToOneField(Person, on_delete=models.CASCADE)
    department = models.ForeignKey(Department, on_delete=models.PROTECT)
    designation = models.CharField(max_length=128)

    def __str__(self) -> str:
        return f"{self.person.full_name}, {self.designation}"


class NonTeachingStaff(models.Model):
    person = models.OneToOneField(Person, on_delete=models.CASCADE)
    department = models.ForeignKey(Department, on_delete=models.PROTECT)
    designation = models.CharField(max_length=128)

    class Meta:
        verbose_name_plural = "non-teaching staff"

    def __str__(self) -> str:
        return f"{self.person.full_name}, {self.designation}"


class ResidentialInformation(models.Model):
    person = models.OneToOneField(Person, on_delete=models.CASCADE)
    residence = models.ForeignKey(Residence, on_delete=models.PROTECT)
    room_number = models.CharField(max_length=16)

    class Meta:
        verbose_name_plural = "residential information"

    def __str__(self) -> str:
        return f"{self.person.full_name}: {self.residence} {self.room_number}"
