from django.apps import AppConfig


class DigiPraveshConfig(AppConfig):
    """Digi Pravesh 2.0 verifier backend.

    Kept self-contained, with no foreign keys into the issuer apps, so it can
    be ported back into omniport-app-digi-pravesh. Models arrive in later
    milestones.
    """

    name = "digipravesh"
    verbose_name = "Digi Pravesh"
