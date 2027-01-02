from django.contrib import admin, messages

from .models import HolderKeyEnrollment


@admin.register(HolderKeyEnrollment)
class HolderKeyEnrollmentAdmin(admin.ModelAdmin):
    """Read-only device list with a revoke action.

    Revoking a device also revokes every credential bound to it and ends the
    owner's sessions, and frees them to enrol a new phone. `replaced_by` shows
    the audit trail when a person moved their wallet to a new phone.
    """

    list_display = (
        "person",
        "platform",
        "status",
        "attestation_verified",
        "attestation_security_level",
        "registered_at",
        "revoked_at",
        "replaced_by",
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

    @admin.action(
        description="Revoke selected devices (lost or stolen phone: the person "
        "may set up a new one; to block someone, use Suspensions)"
    )
    def revoke_devices(self, request, queryset) -> None:
        # Imported here: the issuance app depends on devices, not the reverse.
        from issuer.issuance.revocation import revoke_device

        devices = credentials = 0
        for enrollment in queryset.filter(status=HolderKeyEnrollment.Status.ACTIVE):
            credentials += revoke_device(
                enrollment,
                f"Revoked by admin {request.user.get_username()}",
                f"admin:{request.user.get_username()}",
            )
            devices += 1
        self.message_user(
            request,
            f"Revoked {devices} device(s) and {credentials} credential(s); "
            "the owners' sessions were ended.",
            messages.SUCCESS,
        )
