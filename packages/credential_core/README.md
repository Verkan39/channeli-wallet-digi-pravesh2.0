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

The sample presentation in `test/vectors` is **1,129 UTF-8 bytes** before QR
encoding. Vectors and usage notes are in that directory.

## Development

```sh
dart pub get
dart format lib test
dart analyze
dart test
```
