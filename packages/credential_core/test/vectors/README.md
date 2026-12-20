# Shared credential_core test vectors

These stable files are the shared integration fixtures for SD-JWT and SD-JWT+KB package tests. They use the RFC 7515 Appendix A.3 P-256 example key as clearly non-production test material. Do not use any key in this directory for real credentials or device identities.

## Files

- `issuer_public_jwk.json`: trusted issuer verification key (`kid` `credential-core-test-key`).
- `credential_sd_jwt.txt`: issuer-signed compact JWT for credential `credential-core-vector-001`.
- `disclosures.json`: two independently salted disclosure values, their encoded SD-JWT disclosure strings, and SHA-256 digests.
- `presentation_sd_jwt_kb.txt`: complete compact SD-JWT+KB presentation revealing both disclosures.
- `device_public_jwk.json`: holder public key embedded in the credential's `cnf.jwk`.
- `device_test_private_jwk.json`: test-only private key used only by tests that need to build a Key Binding JWT. It is public sample material and has no security value. Never use it outside tests.
- `status_list_jwt.txt`: signed Token Status List JWT. Index 0 has status 0 (valid); other indices in the first byte are also clear.
- `metadata.json`: expected issuer, audience, Status List URI, and fixed test clock times.

## Verification flow

The main presentation vector is checked in order: issuer signature and credential metadata; disclosure digest matching; holder signature and `sd_hash`; audience and Key Binding JWT `iat` freshness; signed Status List signature, freshness, URI, and status index. The fixture clock is fixed at `2026-12-20T12:00:00Z`; the Status List retrieval time is recorded in `metadata.json`.

The artifacts are static so tests do not depend on randomness or produce signatures at runtime. Tests can make in-memory altered copies to cover rejection paths. The holder private key is included only to support builder/signing tests and is not needed to verify the published presentation.

The vector-backed tests include the end-to-end presentation verifier, issuer JWT verifier, disclosure verifier, and Key Binding JWT verifier. Other tests retain small local inputs when they isolate serialization, malformed-input, selection, or specific failure behavior.
