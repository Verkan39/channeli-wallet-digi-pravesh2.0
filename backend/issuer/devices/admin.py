from django.contrib import admin, messages

from .models import HolderKeyEnrollment


@admin.register(HolderKeyEnrollment)
class HolderKeyEnrollmentAdmin(admin.ModelAdmin):
    """Read-only device list with a revoke action.

    Revoking here frees the person to enrol a new phone. Revoking the
    credentials bound to the device arrives with the Status List (M5).
    """

    list_display = (
        "person",
        "platform",
        "status",
        "attestation_verified",
        "attestation_security_level",
        "registered_at",
    )
    list_filter = (
        "status",
        "platform",
        "attestation_verified",
        "attestation_security_level",
    )
    search_fields = ("person__channel_i_subject", "key_thumbprint")
    readonly_fields = [field.name for field in HolderKeyEnrollment._meta.fields]
    actions = ["revoke_devices"]

    def has_add_permission(self, request) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False

    @admin.action(description="Revoke selected devices")
    def revoke_devices(self, request, queryset) -> None:
        count = 0
        for enrollment in queryset.filter(status=HolderKeyEnrollment.Status.ACTIVE):
            enrollment.revoke(f"Revoked by admin {request.user.get_username()}")
            count += 1
        self.message_user(request, f"Revoked {count} device(s).", messages.SUCCESS)
