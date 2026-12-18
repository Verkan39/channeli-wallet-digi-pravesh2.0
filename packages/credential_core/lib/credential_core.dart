/// Shared credential and presentation logic for Channel i Wallet and
/// Digi Pravesh 2.0.
///
/// Import this library as the package's public API.
library credential_core;

export 'src/models/credential_envelope.dart';
export 'src/models/credential_type.dart';
export 'src/models/disclosure.dart';
export 'src/models/presentation.dart';
export 'src/models/verification_outcome.dart';
export 'src/format/key_binding_jwt_builder.dart';
export 'src/format/sd_jwt.dart';
export 'src/format/sd_jwt_disclosure_codec.dart';
export 'src/services/clock.dart';
export 'src/services/jws_crypto.dart';
export 'src/services/secure_random_source.dart';
export 'src/verification/issuer_jwt_verifier.dart';
export 'src/verification/key_binding_jwt_verifier.dart';
export 'src/verification/presentation_verifier.dart';
export 'src/verification/presentation_proof_verifier.dart';
export 'src/verification/sd_jwt_disclosure_verifier.dart';
export 'src/verification/status_list_verifier.dart';
