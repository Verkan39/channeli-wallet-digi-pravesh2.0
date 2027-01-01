import json
from datetime import datetime, timedelta
from pathlib import Path

from django.core.management.base import BaseCommand

from issuer.datasource import demo_data
from issuer.issuance.claims import credentials_for
from issuer.issuance.sdjwt import build_credential
from issuer.issuance.testkeys import (
    read_vector_json,
    vector_device_public_jwk,
    vector_issuer_signer,
    vectors_dir,
)
from issuer.status.builder import sign_status_list

GENERATED_PATTERNS = ("*.txt", "*.json", "*.png", "README.md")
# The backend-signed Status List these credentials point to.
STATUS_LIST_PATH = "/status/backend"
STATUS_LIST_SIZE = 2**20
# This credential is revoked in that list, to prove revocation end to end.
REVOKED_SLOT = ("ciw-demo-kabir", "residence")


class Command(BaseCommand):
    help = (
        "Write issuer-generated test vectors for the demo people to "
        "test-vectors/backend/, signed with the public test issuer key and "
        "bound to the test device key, for credential_core to verify."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument("--out", type=Path, default=None, help="Output directory.")

    def handle(self, *args, out: Path | None, **options) -> None:
        out = out or vectors_dir() / "backend"
        reference = read_vector_json("metadata.json")
        verification_time = datetime.fromisoformat(reference["verification_time"])
        issued_at = verification_time - timedelta(days=1)
        signer = vector_issuer_signer()
        holder = vector_device_public_jwk()

        out.mkdir(parents=True, exist_ok=True)
        # Only files this command generates are removed, never anything else.
        for pattern in GENERATED_PATTERNS:
            for stale in out.glob(pattern):
                stale.unlink()
        (out / "photos").mkdir(exist_ok=True)
        for stale in (out / "photos").glob("*.png"):
            stale.unlink()

        status_list_uri = reference["issuer"].rstrip("/") + STATUS_LIST_PATH
        revoked_indexes: list[int] = []
        index = 0
        people = []
        for demo in demo_data.DEMO_PEOPLE:
            photo = demo_data.avatar_png(demo)
            (out / "photos" / f"{demo.user_id}.png").write_bytes(photo)
            entries = []
            for draft in credentials_for(demo.to_attributes(photo)):
                # Distinct, spread-out indexes, as random allocation gives.
                index += 1
                status_index = (index * 7919) % STATUS_LIST_SIZE
                revoked = (demo.user_id, draft.slot) == REVOKED_SLOT
                if revoked:
                    revoked_indexes.append(status_index)
                credential = build_credential(
                    draft,
                    holder_jwk=holder,
                    status_list_uri=status_list_uri,
                    status_list_index=status_index,
                    signer=signer,
                    issuer=reference["issuer"],
                    lifetime=timedelta(days=30),
                    issued_at=issued_at,
                )
                name = f"credential_{demo.user_id}_{draft.slot.replace(':', '_')}.txt"
                (out / name).write_text(credential.compact + "\n")
                entries.append(
                    {
                        "file": f"backend/{name}",
                        "slot": draft.slot,
                        "credential_type": str(draft.credential_type),
                        "jti": credential.jti,
                        "claims": draft.claims,
                        "status_list_index": status_index,
                        "revoked": revoked,
                        "utf8_bytes": len(credential.compact.encode()),
                    }
                )
            people.append(
                {
                    "subject": demo.user_id,
                    "description": demo.description,
                    "photo": f"backend/photos/{demo.user_id}.png",
                    "credentials": entries,
                }
            )

        status_list_signed_at = verification_time - timedelta(minutes=10)
        status_list = sign_status_list(
            uri=status_list_uri,
            size=STATUS_LIST_SIZE,
            revoked_indexes=revoked_indexes,
            signer=signer,
            issuer=reference["issuer"],
            issued_at=status_list_signed_at,
            ttl_seconds=86400,
        )
        (out / "status_list.txt").write_text(status_list + "\n")

        metadata = {
            "generated_by": "backend: manage.py generate_backend_vectors",
            "issuer": reference["issuer"],
            "issuer_kid": signer.kid,
            "status_list_uri": status_list_uri,
            "status_list": "backend/status_list.txt",
            "status_list_signed_at": status_list_signed_at.isoformat().replace(
                "+00:00", "Z"
            ),
            "verification_time": reference["verification_time"],
            "status_list_retrieved_at": reference["status_list_retrieved_at"],
            "audience": reference["audience"],
            "people": people,
        }
        (out / "metadata.json").write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n"
        )
        (out / "README.md").write_text(_README)
        total = sum(len(p["credentials"]) for p in people)
        self.stdout.write(self.style.SUCCESS(f"Wrote {total} credentials to {out}"))


_README = """# Issuer-generated test vectors

Credentials issued by the Python backend for the fictional demo people
(`backend/issuer/datasource/demo_data.py`), signed with the public test issuer
key and bound to the test device key from `../keys/`. The Dart package
verifies them in `test/conformance/backend_vectors_test.dart`, which proves
the issuer and `credential_core` agree.

> **Generated file.** Regenerate from `backend/` with
> `uv run python manage.py generate_backend_vectors`. Salts and `jti` values
> are random on each run, as in real issuance.

- `metadata.json` lists every person, the credentials they receive, and the
  expected claims. People with an empty list must receive nothing (the
  graduate and the guest).
- `photos/` holds each person's display picture; `photo_hash` is the SHA-256
  of those exact bytes.
- `status_list.txt` is a Status List signed by the backend's own builder
  (`issuer/status/builder.py`). Each credential has its own index; Kabir's
  Residence credential is revoked in it, so verifying a presentation of that
  credential must report `revoked` and every other one must pass.
"""
