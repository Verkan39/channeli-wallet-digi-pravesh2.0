# credential_core

Shared Dart package for credential and presentation formats used by Channel i
Wallet and Digi Pravesh 2.0.

The package's public entry point is `lib/credential_core.dart`. It currently
exports typed models for the SD-JWT credential envelope, an individual
disclosure, an SD-JWT+KB presentation, and verification outcomes. These models
support structured JSON conversion; compact SD-JWT encoding and cryptographic
verification are planned for later milestones.

App UI, platform key storage, network access, and backend persistence are
outside this package.

## Development

From this directory, use the Dart SDK to resolve package metadata and run
analysis or tests as the package is implemented:

```sh
dart pub get
dart analyze
dart test
```
