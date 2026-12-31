from django.contrib import admin

from .models import IssuerSigningKey


@admin.register(IssuerSigningKey)
class IssuerSigningKeyAdmin(admin.ModelAdmin):
    """Read-only for now; staging, activation, and rotation arrive in M7."""

    list_display = ("kid", "state", "backend", "created_at", "activated_at")
    list_filter = ("state", "backend")
    readonly_fields = [field.name for field in IssuerSigningKey._meta.fields]

    def has_add_permission(self, request) -> bool:
        return False

    def has_change_permission(self, request, obj=None) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False
