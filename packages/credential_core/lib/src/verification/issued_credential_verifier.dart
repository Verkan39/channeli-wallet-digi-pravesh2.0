import '../format/sd_jwt.dart';
import '../format/sd_jwt_disclosure_codec.dart';
import '../models/credential_type.dart';
import '../models/verification_outcome.dart';
import '../services/clock.dart';
import '../services/jwk_thumbprint.dart';
import 'issuer_jwt_verifier.dart';

/// A credential the wallet received and verified as its own.
class ReceivedCredential {
  ReceivedCredential({
    required this.credentialType,
    required this.issuerJwt,
    required this.sdJwt,
    required Map<String, Object?> claims,
  }) : claims = Map.unmodifiable(claims);

  final CredentialType credentialType;
  final VerifiedIssuerJwt issuerJwt;

  /// The full credential with every disclosure, as the wallet stores it.
  final SdJwt sdJwt;

  /// Every claim, verified against the issuer's signed digests.
  final Map<String, Object?> claims;

  String get jti => issuerJwt.envelope.jti;
  DateTime get expiresAt => issuerJwt.envelope.expiresAt;
}

/// Result of checking a credential received from the issuer.
class IssuedCredentialVerificationResult {
  const IssuedCredentialVerificationResult._({
    required this.outcome,
    this.credential,
  });

  factory IssuedCredentialVerificationResult.valid(ReceivedCredential c) =>
      IssuedCredentialVerificationResult._(
        outcome: const VerificationOutcome.valid(),
        credential: c,
      );

  factory IssuedCredentialVerificationResult.invalid(
    VerificationFailure failure,
  ) =>
      IssuedCredentialVerificationResult._(
        outcome: VerificationOutcome.invalid(failure),
      );

  final VerificationOutcome outcome;
  final ReceivedCredential? credential;

  bool get isValid => outcome.isValid;
}

/// Lets the wallet check a credential the issuer sent it before storing it.
///
/// Unlike presentation verification, the wallet holds every disclosure, so
/// this requires the disclosures to match the signed `_sd` digests exactly:
/// none missing, none extra. It also requires the credential to be bound to
/// this phone's device key, and returns the verified claims.
class IssuedCredentialVerifier {
  IssuedCredentialVerifier({
    Clock clock = const SystemClock(),
    IssuerJwtVerifier? issuerJwtVerifier,
  }) : issuerJwtVerifier = issuerJwtVerifier ?? IssuerJwtVerifier(clock: clock);

  final IssuerJwtVerifier issuerJwtVerifier;

  Future<IssuedCredentialVerificationResult> verify({
    required String compactSdJwt,
    required Iterable<Map<String, Object?>> trustedIssuerKeys,
    required String expectedIssuer,
    required Map<String, Object?> holderPublicJwk,
  }) async {
    late final SdJwt sdJwt;
    try {
      sdJwt = SdJwt.parse(compactSdJwt);
    } on FormatException {
      return _invalid(VerificationFailure.malformed);
    }

    final issuerResult = await issuerJwtVerifier.verify(
      compactJwt: sdJwt.issuerSignedJwt,
      trustedKeys: trustedIssuerKeys,
      expectedIssuer: expectedIssuer,
    );
    if (!issuerResult.isValid) return _invalid(issuerResult.outcome.failure!);
    final issuerJwt = issuerResult.verifiedJwt!;

    final signedDigests = issuerJwt.envelope.disclosureDigests.toSet();
    final heldDigests = sdJwt.disclosures.map((d) => d.digest).toList();
    if (heldDigests.toSet().length != heldDigests.length ||
        !_sameSet(heldDigests.toSet(), signedDigests)) {
      return _invalid(VerificationFailure.disclosureMismatch);
    }

    final claims = <String, Object?>{};
    for (final EncodedDisclosure d in sdJwt.disclosures) {
      if (claims.containsKey(d.disclosure.claimName)) {
        return _invalid(VerificationFailure.disclosureMismatch);
      }
      claims[d.disclosure.claimName] = d.disclosure.claimValue;
    }

    try {
      if (jwkThumbprint(issuerJwt.envelope.holderKeyJwk) !=
          jwkThumbprint(holderPublicJwk)) {
        return _invalid(VerificationFailure.holderKeyMismatch);
      }
    } on ArgumentError {
      return _invalid(VerificationFailure.malformed);
    }

    final type = _credentialType(claims);
    if (type == null) return _invalid(VerificationFailure.malformed);
    try {
      claims.forEach(type.validateClaimValue);
    } on ArgumentError {
      return _invalid(VerificationFailure.malformed);
    }

    return IssuedCredentialVerificationResult.valid(
      ReceivedCredential(
        credentialType: type,
        issuerJwt: issuerJwt,
        sdJwt: sdJwt,
        claims: claims,
      ),
    );
  }
}

/// Works out the credential type from its claims, since the format carries no
/// separate type identifier: Residence credentials have `hostel_name`; the
/// `role` value distinguishes Student from Faculty/Staff.
CredentialType? _credentialType(Map<String, Object?> claims) {
  if (claims.containsKey('hostel_name')) return CredentialType.residence;
  final role = claims['role'];
  for (final type in CredentialType.values) {
    if (type.allowedRoles.contains(role)) return type;
  }
  return null;
}

bool _sameSet(Set<String> a, Set<String> b) =>
    a.length == b.length && a.containsAll(b);

IssuedCredentialVerificationResult _invalid(VerificationFailure failure) =>
    IssuedCredentialVerificationResult.invalid(failure);
