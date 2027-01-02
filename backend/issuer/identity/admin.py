from django import forms
from django.contrib import admin, messages
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html

from .models import Person, Suspension, WalletSession


class SuspensionInline(admin.TabularInline):
    model = Suspension
    extra = 0
    can_delete = False
    fields = ("suspended_at", "suspended_by", "reason", "lifted_at", "lifted_by")
    readonly_fields = fields
    show_change_link = True

    def has_add_permission(self, request, obj=None) -> bool:
        return False


@admin.register(Person)
class WalletPersonAdmin(admin.ModelAdmin):
    list_display = ("channel_i_subject", "created_at", "suspended")
    search_fields = ("channel_i_subject",)
    readonly_fields = ("channel_i_subject", "created_at", "suspension")
    inlines = [SuspensionInline]

    def has_add_permission(self, request) -> bool:
        return False

    @admin.display(boolean=True, description="Suspended")
    def suspended(self, person: Person) -> bool:
        return person.is_suspended

    @admin.display(description="Suspension")
    def suspension(self, person: Person) -> str:
        active = person.active_suspension()
        if active is not None:
            url = reverse("admin:identity_suspension_change", args=[active.pk])
            return format_html(
                'Suspended since {} by {}. <a href="{}">Lift the suspension</a>',
                active.suspended_at.strftime("%d %b %Y %H:%M"),
                active.suspended_by,
                url,
            )
        url = reverse("admin:identity_suspension_add") + f"?person={person.pk}"
        return format_html(
            'Not suspended. <a href="{}">Suspend this person</a> (revokes all '
            "their credentials and blocks sign-in until lifted).",
            url,
        )


class SuspensionForm(forms.ModelForm):
    class Meta:
        model = Suspension
        fields = ("person", "reason", "lift_note")

    def clean(self):
        data = super().clean()
        person = data.get("person")
        if self.instance.pk is None and person is not None and person.is_suspended:
            raise forms.ValidationError("This person is already suspended.")
        return data


@admin.register(Suspension)
class SuspensionAdmin(admin.ModelAdmin):
    """Suspend a person (add) or lift a suspension (write a note and save).
    Suspending revokes every credential, which reaches the gates through the
    Status List, and ends every session; the device key stays enrolled."""

    form = SuspensionForm
    list_display = ("person", "suspended_at", "suspended_by", "lifted_at")
    list_filter = (("lifted_at", admin.EmptyFieldListFilter),)
    search_fields = ("person__channel_i_subject",)
    raw_id_fields = ("person",)

    def has_delete_permission(self, request, obj=None) -> bool:
        return False

    def get_fields(self, request, obj=None):
        if obj is None:
            return ("person", "reason")
        return (
            "person",
            "reason",
            "suspended_at",
            "suspended_by",
            "lift_note",
            "lifted_at",
            "lifted_by",
        )

    def get_readonly_fields(self, request, obj=None):
        if obj is None:
            return ()
        fixed = ("person", "reason", "suspended_at", "suspended_by", "lifted_at")
        fixed += ("lifted_by",)
        return fixed + (("lift_note",) if obj.lifted_at else ())

    def get_form(self, request, obj=None, change=False, **kwargs):
        form = super().get_form(request, obj, change, **kwargs)
        if (
            obj is not None
            and obj.lifted_at is None
            and "lift_note" in form.base_fields
        ):
            form.base_fields["lift_note"].help_text = (
                "To lift the suspension, write why and save. The person can "
                "then sign in again; new credentials are issued at their next "
                "sync (revoked ones stay revoked)."
            )
        return form

    def save_model(self, request, obj, form, change) -> None:
        from issuer.issuance.revocation import lift_suspension, suspend_person

        admin_name = f"admin:{request.user.get_username()}"
        if not change:
            suspension = suspend_person(obj.person, obj.reason, admin_name)
            obj.pk = suspension.pk
            self.message_user(
                request,
                f"Suspended {obj.person}: all credentials revoked and sessions "
                "ended. Gates refuse them after their next Status List sync.",
                messages.SUCCESS,
            )
            return
        note = form.cleaned_data.get("lift_note", "").strip()
        if obj.lifted_at is None and note:
            lift_suspension(obj, note, admin_name)
            self.message_user(request, f"Lifted the suspension of {obj.person}.")
        elif obj.lifted_at is None:
            self.message_user(
                request,
                "Still suspended: write a note to lift the suspension.",
                messages.WARNING,
            )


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
