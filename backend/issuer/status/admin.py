from django.contrib import admin

from .allocation import fill_level, held_slots
from .models import StatusList


@admin.register(StatusList)
class StatusListAdmin(admin.ModelAdmin):
    list_display = ("uri", "size", "held", "fill", "created_at")
    readonly_fields = ("uri", "size", "created_at")

    def has_add_permission(self, request) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False

    @admin.display(description="Held slots")
    def held(self, status_list: StatusList) -> int:
        return held_slots(status_list)

    @admin.display(description="Fill")
    def fill(self, status_list: StatusList) -> str:
        return f"{fill_level(status_list):.2%}"
