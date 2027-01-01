/// Shared credential and presentation logic for Channel i Wallet and
/// Digi Pravesh 2.0.
///
/// Import this library as the package's public API.
library credential_core;

/// Credential claims and metadata carried by the issuer-signed JWT.
export 'src/models/credential_envelope.dart';

/// Student, Faculty/Staff, and Residence claim groupings.
export 'src/models/credential_type.dart';

/// Valid, expiring soon, expired, or revoked, as a credential card shows it.
export 'src/models/credential_display_status.dart';

/// A selectively disclosable claim and its salt.
export 'src/models/disclosure.dart';

/// A parsed credential presentation with its selected disclosures and proof.
export 'src/models/presentation.dart';

/// Success or a specific failure from credential verification.
export 'src/models/verification_outcome.dart';

/// Builds the self-signed proof a wallet sends to enrol its device key.
export 'src/format/enrolment_proof_builder.dart';

/// Builds a holder-signed Key Binding JWT for selected disclosures.
export 'src/format/key_binding_jwt_builder.dart';

/// Parses and serializes SD-JWT compact credentials.
export 'src/format/sd_jwt.dart';

/// Encodes, parses, and hashes SD-JWT disclosures.
export 'src/format/sd_jwt_disclosure_codec.dart';

/// Clock interface and system clock implementation for time checks.
export 'src/services/clock.dart';

/// Interfaces and ES256 implementation for JWS signing and verification.
export 'src/services/jws_crypto.dart';

/// RFC 7638 JWK thumbprints for comparing and identifying public keys.
export 'src/services/jwk_thumbprint.dart';

/// Interface for cryptographically secure random bytes.
export 'src/services/secure_random_source.dart';

/// Verifies issuer-signed credential JWTs and their envelope claims.
export 'src/verification/issuer_jwt_verifier.dart';

/// Lets the wallet verify a credential the issuer sent it.
export 'src/verification/issued_credential_verifier.dart';

/// Verifies holder signatures and `sd_hash` binding.
export 'src/verification/key_binding_jwt_verifier.dart';

/// Runs the full presentation verification sequence.
export 'src/verification/presentation_verifier.dart';

/// Runs issuer, disclosure, and holder-proof checks in order.
export 'src/verification/presentation_proof_verifier.dart';

/// Checks disclosure digests against the issuer-signed digest list.
export 'src/verification/sd_jwt_disclosure_verifier.dart';

/// Verifies a signed Status List and checks a credential's status index.
export 'src/verification/status_list_verifier.dart';
