"""Start-up checks for device enrolment (`manage.py check`)."""

from __future__ import annotations

from django.conf import settings
from django.core.checks import Error, Tags, Warning, register

POLICIES = {"record", "require_hardware"}


@register()
def attestation_policy(app_configs, **kwargs) -> list[Error]:
    if settings.ATTESTATION_POLICY not in POLICIES:
        return [
            Error(
                f"Unknown ATTESTATION_POLICY {settings.ATTESTATION_POLICY!r}; "
                "use record or require_hardware.",
                id="devices.E001",
            )
        ]
    return []


@register(Tags.security, deploy=True)
def attestation_policy_in_production(app_configs, **kwargs) -> list[Warning]:
    if not settings.DEBUG and settings.ATTESTATION_POLICY == "record":
        return [
            Warning(
                "ATTESTATION_POLICY=record accepts keys that are not "
                "hardware-backed (software keys can be copied off the phone).",
                hint="Remove ATTESTATION_POLICY, or set it to require_hardware.",
                id="devices.W001",
            )
        ]
    return []
