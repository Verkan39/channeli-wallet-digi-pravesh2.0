# credential_core

Shared Dart package for credential and presentation formats used by Channel i
Wallet and Digi Pravesh 2.0.

The package's public entry point is `lib/credential_core.dart`. It currently
exports typed models for the SD-JWT credential envelope, an individual
disclosure, an SD-JWT+KB presentation, and verification outcomes. These models
support structured JSON conversion. The package also encodes individual
SD-JWT disclosures, calculates their SHA-256 digests, and serializes/parses
bare SD-JWT compact strings. Full SD-JWT+KB presentation serialization,
key-binding proof generation, and credential verification are planned for
later milestones.

It also exposes `CredentialType` and each type's `claimNames` set for the
Student, Faculty/Staff, and Residence claim groupings in the format document.
These are schema mappings; they do not add a credential-type claim to the
SD-JWT.

The public API also defines `JwsSigner`, `IssuerJwsSigner`, `HolderKeySigner`,
`JwsVerifier`, `SecureRandomSource`, and `Clock` interfaces. The wallet can
provide a platform-backed holder signer and secure random source;
`SystemClock` is the default system-time implementation. The issuer backend is
Python, so it follows the same format contract with its own implementation
rather than implementing these Dart interfaces.

App UI, platform key storage, network access, and backend persistence are
outside this package.

## Development

From this directory, use the Dart SDK to resolve package metadata and run
analysis or tests as the package is implemented:

```sh
dart pub get
dart format lib test
dart analyze
dart test
```
