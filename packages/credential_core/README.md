# credential_core

Shared Dart package for SD-JWT credentials and SD-JWT+KB presentations used by
Channel i Wallet and Digi Pravesh 2.0.

## Integration

- **Issuer:** follow the shared format; signing and key custody stay in the
  backend.
- **Wallet:** create disclosures and presentations using a platform-backed
  `HolderKeySigner`.
- **Verifier:** call `PresentationVerifier` with trusted keys, expected issuer
  and audience, and the signed Status List.

The package handles formats and verification. UI, platform key storage, network
access, and persistence belong to the apps and backend.

## Format profile

- Issuer-signed credential JWTs carry the header `typ: ciw+sd-jwt`
  (`credentialJwtType`); the verifier rejects any other type.
- Claim values follow the per-claim rules in `CredentialTypeClaimSchema`
  (for example `current_year` is an integer, `photo_hash` is a 43-character
  Base64URL SHA-256 digest). `SdJwtDisclosureCodec.create` enforces them.
- Status List tokens omit `exp`. Verifiers reject a list more than 24 hours
  after its `iat` (`StatusListVerifier.maxTokenAge`), so the issuer must
  re-sign it regularly.
- `jwkThumbprint` computes RFC 7638 thumbprints for key IDs and key comparison.

## Test vectors

Shared vectors live at the repository root in
[`test-vectors/`](../../test-vectors/README.md), so the issuer backend and
reviewers can use them too. They include credentials of every type, valid
presentations, and invalid presentations mapped to the failure a verifier must
report. Presentation sizes before QR encoding range from 1,308 bytes (Residence
gate: hostel name and photo hash) to 1,920 bytes (Student, all claims).

Regenerate them only when the format changes:

```sh
dart run tool/generate_vectors.dart
```

## Development

```sh
dart pub get
dart format lib test
dart analyze
dart test
```
