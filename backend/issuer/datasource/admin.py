"""Editable seed data, so changes such as a new hostel or graduation can be
simulated before Channel i is connected."""

from django.contrib import admin

from .models import (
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


class RoleInline(admin.TabularInline):
    model = Role
    extra = 0


class StudentInline(admin.StackedInline):
    model = Student
    extra = 0


class FacultyMemberInline(admin.StackedInline):
    model = FacultyMember
    extra = 0


class NonTeachingStaffInline(admin.StackedInline):
    model = NonTeachingStaff
    extra = 0


class ResidentialInformationInline(admin.StackedInline):
    model = ResidentialInformation
    extra = 0


@admin.register(Person)
class PersonAdmin(admin.ModelAdmin):
    list_display = ("full_name", "user_id")
    search_fields = ("full_name", "user_id")
    inlines = [
        RoleInline,
        StudentInline,
        FacultyMemberInline,
        NonTeachingStaffInline,
        ResidentialInformationInline,
    ]


@admin.register(Branch)
class BranchAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "degree", "department")


@admin.register(Degree)
class DegreeAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "graduation")


admin.site.register(Department)
admin.site.register(Residence)
