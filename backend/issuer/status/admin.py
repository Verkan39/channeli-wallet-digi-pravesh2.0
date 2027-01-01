from django.contrib import admin, messages
from django.utils import timezone
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from .allocation import fill_level, held_slots
from .builder import publish_status_list
from .models import StatusList


@admin.register(StatusList)
class StatusListAdmin(admin.ModelAdmin):
    list_display = (
        "uri",
        "version",
        "last_signed",
        "revoked_count",
        "held",
        "fill",
    )
    readonly_fields = [
        field.name for field in StatusList._meta.fields if field.name != "token"
    ]
    actions = ["publish_now"]

    def has_add_permission(self, request) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False

    def has_change_permission(self, request, obj=None) -> bool:
        return False

    @admin.display(description="Last signed")
    def last_signed(self, status_list: StatusList) -> str:
        if status_list.issued_at is None:
            return mark_safe('<strong style="color:#cf222e">never</strong>')  # noqa: S308 - constant
        minutes = int((timezone.now() - status_list.issued_at).total_seconds() // 60)
        label = f"{minutes} min ago"
        if status_list.is_stale():
            return format_html(
                '<strong style="color:#cf222e">{} (stale)</strong>', label
            )
        return label

    @admin.display(description="Held slots")
    def held(self, status_list: StatusList) -> int:
        return held_slots(status_list)

    @admin.display(description="Fill")
    def fill(self, status_list: StatusList) -> str:
        return f"{fill_level(status_list):.2%}"

    @admin.action(description="Publish now (re-sign)")
    def publish_now(self, request, queryset) -> None:
        for status_list in queryset:
            try:
                published = publish_status_list(status_list.pk)
            except Exception as exc:  # noqa: BLE001 - shown to the admin
                self.message_user(
                    request,
                    f"{status_list.uri}: not published ({exc}).",
                    messages.ERROR,
                )
            else:
                self.message_user(
                    request,
                    f"{published.uri}: published version {published.version} "
                    f"({published.revoked_count} revoked).",
                    messages.SUCCESS,
                )
