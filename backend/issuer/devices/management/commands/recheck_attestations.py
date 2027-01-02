from django.core.management.base import BaseCommand

from issuer.devices.attestation import recheck_enrollment_chain
from issuer.devices.models import HolderKeyEnrollment


class Command(BaseCommand):
    help = (
        "Re-run the current attestation checks on every active Android "
        "device's stored chain, and list devices that no longer meet the "
        "hardware requirement. Nothing is changed unless --save is given; "
        "revoke listed devices in the admin."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--save",
            action="store_true",
            help="Store the new results on each device.",
        )

    def handle(self, *args, save: bool = False, **options) -> None:
        devices = HolderKeyEnrollment.objects.filter(
            status=HolderKeyEnrollment.Status.ACTIVE,
            platform=HolderKeyEnrollment.Platform.ANDROID,
        ).select_related("person")
        failing = 0
        for device in devices:
            result = recheck_enrollment_chain(
                device.attestation_chain, device.public_jwk, device.registered_at
            )
            before = bool(device.attestation_details.get("meets_hardware_requirement"))
            if not result.meets_hardware_requirement:
                failing += 1
                change = "was passing" if before else "never passed"
                problems = ", ".join(result.problems) or "none"
                self.stdout.write(
                    f"Device {device.pk} of {device.person}: fails ({change}); "
                    f"problems: {problems}"
                )
            if save:
                device.attestation_verified = result.verified
                device.attestation_security_level = result.security_level
                device.attestation_details = result.to_json()
                device.save(
                    update_fields=[
                        "attestation_verified",
                        "attestation_security_level",
                        "attestation_details",
                    ]
                )
        self.stdout.write(
            self.style.SUCCESS(
                f"Checked {devices.count()} active Android devices; "
                f"{failing} do not meet the hardware requirement."
            )
        )
