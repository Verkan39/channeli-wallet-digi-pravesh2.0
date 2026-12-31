import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from issuer.jose import jwk_thumbprint, public_jwk
from issuer.signing.signers import SignerError, local_key_path


class Command(BaseCommand):
    help = (
        "Create a development P-256 signing key in LOCAL_SIGNING_KEY_DIR "
        "(mode 0600). Refused when DEBUG is off or the directory is inside the "
        "repository."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--name",
            default="dev-signing-key.pem",
            help="Key file name inside LOCAL_SIGNING_KEY_DIR.",
        )

    def handle(self, *args, name: str, **options) -> None:
        if not settings.DEBUG:
            raise CommandError("Development keys can only be created with DEBUG on.")
        key_dir = Path(settings.LOCAL_SIGNING_KEY_DIR).resolve()
        repo_root = Path(settings.REPO_ROOT).resolve()
        if key_dir == repo_root or repo_root in key_dir.parents:
            raise CommandError(
                f"LOCAL_SIGNING_KEY_DIR ({key_dir}) is inside the repository; "
                "keys must live outside it."
            )
        try:
            path = local_key_path(name)
        except SignerError as exc:
            raise CommandError(str(exc)) from exc
        if path.exists():
            raise CommandError(f"{path} already exists; not overwriting it.")

        key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Create with 0600 from the start so the key is never world-readable.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)

        kid = jwk_thumbprint(public_jwk(key.public_key()))
        self.stdout.write(self.style.SUCCESS(f"Created {path}"))
        self.stdout.write(f"kid: {kid}")
        self.stdout.write(
            f"Register it with: manage.py register_signing_key --ref {name} --activate"
        )
