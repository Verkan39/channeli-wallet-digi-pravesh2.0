# Issuer-generated test vectors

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
