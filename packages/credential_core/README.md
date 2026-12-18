# credential_core

Shared Dart package for credential and presentation formats used by Channel i
Wallet and Digi Pravesh 2.0.

The package's public entry point is `lib/credential_core.dart`. It currently
exports typed models for the SD-JWT credential envelope, an individual
disclosure, an SD-JWT+KB presentation, and verification outcomes. These models
support structured JSON conversion. The package also encodes individual
SD-JWT disclosures, calculates their SHA-256 digests, and serializes/parses
bare SD-JWT compact strings. A holder can build an SD-JWT+KB presentation
from the issuer-signed JWT and selected encoded disclosures; the presentation
preserves those exact disclosures and serializes the compact form when given
the Key Binding JWT. `KeyBindingJwtBuilder` creates the holder-signed proof
with `sd_hash`, `aud`, and `iat` claims through the caller-provided device-key
signer. The verification API now checks the issuer signature, disclosures,
holder signature, and `sd_hash`, then checks audience, `iat` freshness, and a
caller-supplied signed Status List before accepting a presentation. The
verifier does not fetch or cache keys or Status Lists; the caller supplies
trusted keys and the list's retrieval time.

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
