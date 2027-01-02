"""Start-up checks for the sign-in configuration (`manage.py check`)."""

from __future__ import annotations

from django.conf import settings
from django.core.checks import Error, register


@register()
def channeli_configuration(app_configs, **kwargs) -> list[Error]:
    from .providers import channeli_problems

    errors = []
    if settings.AUTH_PROVIDER == "channeli":
        errors.extend(
            Error(problem, id="identity.E001") for problem in channeli_problems()
        )
    elif settings.DATA_SOURCE == "channeli":
        errors.append(
            Error(
                "DATA_SOURCE=channeli needs AUTH_PROVIDER=channeli: the data is "
                "read with the grant each person gives at sign-in.",
                id="identity.E002",
            )
        )
    if settings.AUTH_PROVIDER not in {"seeded", "channeli"}:
        errors.append(
            Error(
                f"Unknown AUTH_PROVIDER {settings.AUTH_PROVIDER!r}.",
                id="identity.E003",
            )
        )
    return errors
