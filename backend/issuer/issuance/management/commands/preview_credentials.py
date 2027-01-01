import json
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from issuer.datasource.base import get_data_source
from issuer.issuance.claims import credentials_for
from issuer.issuance.sdjwt import build_credential
from issuer.issuance.testkeys import vector_device_public_jwk
from issuer.signing.signers import get_active_signer


class Command(BaseCommand):
    help = (
        "Development only: show the credentials the active signing key would "
        "issue for a seeded person. Nothing is stored; the Status List index "
        "is a placeholder and the holder is the test device key unless "
        "--holder-jwk is given."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument("--subject", help="Person's user_id, e.g. ciw-demo-aarav.")
        parser.add_argument(
            "--holder-jwk", type=Path, help="JSON file with a public P-256 JWK."
        )
        parser.add_argument(
            "--list",
            dest="list_only",
            action="store_true",
            help="List the available subjects.",
        )

    def handle(self, *args, subject, holder_jwk, list_only: bool, **options) -> None:
        if not settings.DEBUG:
            raise CommandError("Previewing credentials is only allowed with DEBUG on.")
        source = get_data_source()
        if list_only or not subject:
            for user_id, name in source.list_subjects():
                self.stdout.write(f"{user_id:<20} {name}")
            if not subject:
                return
        person = source.get_person(subject)
        if person is None:
            raise CommandError(f"No person with subject {subject!r}; try --list.")

        holder = (
            json.loads(holder_jwk.read_text())
            if holder_jwk
            else vector_device_public_jwk()
        )
        drafts = credentials_for(person)
        if not drafts:
            self.stdout.write(f"{person.full_name} is not eligible for any credential.")
            return

        signer = get_active_signer()
        for draft in drafts:
            credential = build_credential(
                draft,
                holder_jwk=holder,
                status_list_uri=f"{settings.ISSUER_ID}/status/preview",
                status_list_index=0,
                signer=signer,
                issuer=settings.ISSUER_ID,
                lifetime=timedelta(days=settings.CREDENTIAL_LIFETIME_DAYS),
            )
            self.stdout.write(self.style.SUCCESS(f"\n== {draft.slot} =="))
            self.stdout.write(f"jti:     {credential.jti}")
            self.stdout.write(f"expires: {credential.expires_at.isoformat()}")
            self.stdout.write(
                f"claims:  {json.dumps(draft.claims, ensure_ascii=False)}"
            )
            self.stdout.write(f"SD-JWT ({len(credential.compact)} bytes):")
            self.stdout.write(credential.compact)
