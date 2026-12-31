from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from issuer.signing.models import IssuerSigningKey
from issuer.signing.signers import LocalFileSigner, SignerError, local_key_path


class Command(BaseCommand):
    help = (
        "Register an issuer signing key's public half. Only local key files are "
        "supported until the KMS signer arrives in M7."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--ref", required=True, help="Key file name in LOCAL_SIGNING_KEY_DIR."
        )
        parser.add_argument(
            "--activate",
            action="store_true",
            help="Make it the active key. Only allowed when no key is active yet; "
            "rotating an active key arrives in M7.",
        )

    def handle(self, *args, ref: str, activate: bool, **options) -> None:
        try:
            signer = LocalFileSigner(local_key_path(ref))
        except SignerError as exc:
            raise CommandError(str(exc)) from exc

        with transaction.atomic():
            if IssuerSigningKey.objects.filter(kid=signer.kid).exists():
                raise CommandError(f"Key {signer.kid} is already registered.")
            active = IssuerSigningKey.objects.select_for_update().filter(
                state=IssuerSigningKey.State.ACTIVE
            )
            if activate and active.exists():
                raise CommandError(
                    "A key is already active. Rotation arrives in M7; register "
                    "without --activate to stage this key."
                )
            IssuerSigningKey.objects.create(
                kid=signer.kid,
                backend=IssuerSigningKey.Backend.LOCAL,
                key_ref=ref,
                public_jwk=signer.public_jwk,
                state=(
                    IssuerSigningKey.State.ACTIVE
                    if activate
                    else IssuerSigningKey.State.STAGED
                ),
                activated_at=timezone.now() if activate else None,
            )
        state = "active" if activate else "staged"
        self.stdout.write(self.style.SUCCESS(f"Registered {signer.kid} as {state}."))
