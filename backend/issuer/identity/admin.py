from django.contrib import admin, messages
from django.utils import timezone

from .models import Person, WalletSession


@admin.register(Person)
class WalletPersonAdmin(admin.ModelAdmin):
    list_display = ("channel_i_subject", "created_at")
    search_fields = ("channel_i_subject",)
    readonly_fields = ("channel_i_subject", "created_at")

    def has_add_permission(self, request) -> bool:
        return False


@admin.register(WalletSession)
class WalletSessionAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "person",
        "created_at",
        "expires_at",
        "revoked_at",
        "revoke_reason",
        "last_seen_at",
    )
    list_filter = ("revoke_reason",)
    search_fields = ("person__channel_i_subject",)
    exclude = ("token_hash",)
    readonly_fields = (
        "person",
        "enrollment",
        "created_at",
        "expires_at",
        "revoked_at",
        "revoke_reason",
        "last_seen_at",
    )
    actions = ["revoke_sessions"]

    def has_add_permission(self, request) -> bool:
        return False

    @admin.action(description="Revoke selected sessions")
    def revoke_sessions(self, request, queryset) -> None:
        count = queryset.filter(revoked_at__isnull=True).update(
            revoked_at=timezone.now(),
            revoke_reason=WalletSession.RevokeReason.ADMIN,
        )
        self.message_user(request, f"Revoked {count} session(s).", messages.SUCCESS)
