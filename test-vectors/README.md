# Channel i Wallet test vectors

Shared, published fixtures for the credential and presentation format. The
`credential_core` package tests verify them, the issuer backend's tests will
too, and reviewers can use them to check any verifier independently.

> **Generated file.** Regenerate with `dart run tool/generate_vectors.dart`
> from `packages/credential_core`. Payloads are deterministic; ECDSA
> signatures change on every run.

## Keys (`keys/`) — test material only

All keys here are public on purpose and have no security value. Never use them
for real credentials or devices.

- `issuer_public_jwk.json` / `issuer_test_private_jwk.json`: the RFC 7515
  Appendix A.3 P-256 example key. Its `kid` is its RFC 7638 thumbprint.
- `device_public_jwk.json` / `device_test_private_jwk.json`: a separate P-256
  key used as the holder device key (`cnf.jwk`).

## Fixed values

- Issuer `https://issuer.example`, audience `digipravesh://verifier`, Status List `https://issuer.example/status/1`.
- Verification time `2026-12-20T12:00:00Z`; Status List signed
  `2026-12-20T11:50:00Z` and downloaded `2026-12-20T11:59:00Z`.
- Credentials issued `2026-12-19T12:00:00Z` with a
  30-day lifetime. Issuer JWT header `typ` is
  `ciw+sd-jwt`.
- Salts are the first 16 bytes of SHA-256 over
  `ciw-test-vector-salt:<type>:<claim>`; `photo_hash` values hash placeholder
  bytes `ciw-test-vector-photo:<person>`.
- `metadata.json` lists every credential, Status List index, and presentation.

## Valid presentations (`valid/`)

Each verifies at the fixed time against `valid/status_list.txt` (index 1 is
revoked; no `exp`). Sizes are the compact serialization in UTF-8 bytes, before
QR encoding.

| File | Credential | Disclosed claims | Bytes |
|---|---|---|---|
| `valid/presentation_student_minimal.txt` | student | `role` | 1415 |
| `valid/presentation_student_full.txt` | student | `role`, `degree`, `branch`, `department`, `current_year`, `enrolment_number`, `photo_hash` | 1920 |
| `valid/presentation_faculty_staff.txt` | facultyStaff | `role`, `department`, `designation` | 1423 |
| `valid/presentation_residence_gate.txt` | residence | `hostel_name`, `photo_hash` | 1308 |

`valid/credential_*.txt` hold what the wallet receives from the issuer
(`<issuer-signed-JWT>~<all disclosures>~`), and
`valid/disclosures_student.json` lists each Student disclosure's salt,
encoding, and digest.

## Invalid presentations (`invalid/`)

`invalid/manifest.json` maps each case to the Status List to use and the
failure a verifier must report.

| File | Expected failure | Case |
|---|---|---|
| `invalid/tampered_disclosure.txt` | `disclosureMismatch` | The revealed role disclosure was edited after issuance. |
| `invalid/replayed_proof.txt` | `staleProof` | A QR captured and scanned two minutes later. |
| `invalid/wrong_holder_key.txt` | `invalidKeyBindingProof` | Credential copied to another phone: the Key Binding JWT is signed by a key other than the credential cnf.jwk. |
| `invalid/expired_credential.txt` | `expired` | A Student credential whose exp has passed. |
| `invalid/revoked_credential.txt` | `revoked` | A Student credential whose Status List bit is set. |
| `invalid/forged_credential.txt` | `invalidSignature` | A credential claiming the issuer kid but signed by a different key. |
| `invalid/wrong_typ.txt` | `malformed` | An issuer-signed JWT whose typ is not ciw+sd-jwt. |
| `invalid/stale_status_list.txt` | `staleStatusList` | A valid presentation checked against a Status List the issuer signed 25 hours ago, although it was downloaded recently. |

## Device enrolment proofs (`enrolment/`)

`valid_proof.txt` is an `enrol+jwt` built by `EnrolmentProofBuilder` with the
device test key, for audience `https://issuer.example` and the nonce in
`manifest.json`, at the fixed verification time. The other files are invalid
proofs; the manifest gives the error the issuer must report for each.

## Issuer-generated vectors (`backend/`)

Credentials issued by the Python backend for the fictional demo people, signed
with the same test issuer key. The Dart package verifies them to prove the
issuer and `credential_core` agree; see `backend/README.md` in this folder.
Regenerate them from `backend/` with
`uv run python manage.py generate_backend_vectors`.
