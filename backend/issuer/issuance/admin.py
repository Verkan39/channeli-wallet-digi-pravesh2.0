from django.contrib import admin, messages
from django.utils import timezone

from .models import Credential, CredentialRevocation
from .revocation import revoke_credentials


class RevocationInline(admin.StackedInline):
    model = CredentialRevocation
    extra = 0
    can_delete = False
    readonly_fields = ("revoked_at", "reason", "revoked_by")

    def has_add_permission(self, request, obj=None) -> bool:
        return False


@admin.register(Credential)
class CredentialAdmin(admin.ModelAdmin):
    """Credential metadata; claim values are never stored."""

    list_display = (
        "person",
        "slot",
        "status",
        "issued_at",
        "expires_at",
        "status_list_index",
    )
    list_filter = ("credential_type", "slot_released")
    search_fields = ("person__channel_i_subject", "jti")
    readonly_fields = [field.name for field in Credential._meta.fields]
    inlines = [RevocationInline]
    actions = ["revoke_selected"]

    def has_add_permission(self, request) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False

    @admin.display(description="Status")
    def status(self, credential: Credential) -> str:
        return credential.display_status(timezone.now())

    @admin.action(
        description="Revoke selected credentials (re-issued at the next sync if "
        "still eligible; to block someone, use Suspensions)"
    )
    def revoke_selected(self, request, queryset) -> None:
        count = revoke_credentials(
            queryset.filter(revocation__isnull=True),
            CredentialRevocation.Reason.ADMIN,
            f"admin:{request.user.get_username()}",
        )
        self.message_user(request, f"Revoked {count} credential(s).", messages.SUCCESS)
