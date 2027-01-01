import '../models/credential_envelope.dart';
import '../models/credential_type.dart';
import '../models/verification_outcome.dart';
import '../services/clock.dart';
import 'issuer_jwt_verifier.dart';
import 'presentation_proof_verifier.dart';
import 'status_list_verifier.dart';

/// Freshness limits for the Key Binding JWT `iat` claim.
class KeyBindingFreshnessPolicy {
  KeyBindingFreshnessPolicy({
    this.maxAge = const Duration(seconds: 30),
    this.allowedFutureSkew = const Duration(seconds: 30),
  }) {
    if (maxAge.isNegative || allowedFutureSkew.isNegative) {
      throw ArgumentError('Freshness durations must not be negative.');
    }
  }

  final Duration maxAge;
  final Duration allowedFutureSkew;
}

/// The outcome of verifying a presentation and, when it is accepted, what it
/// proved.
class PresentationVerificationResult {
  const PresentationVerificationResult._({
    required this.outcome,
    this.claims = const {},
    this.credentialType,
    this.envelope,
  });

  factory PresentationVerificationResult.invalid(VerificationFailure failure) =>
      PresentationVerificationResult._(
        outcome: VerificationOutcome.invalid(failure),
      );

  factory PresentationVerificationResult.valid({
    required Map<String, Object?> claims,
    required CredentialEnvelope envelope,
  }) =>
      PresentationVerificationResult._(
        outcome: const VerificationOutcome.valid(),
        claims: Map.unmodifiable(claims),
        credentialType: credentialTypeForClaims(claims),
        envelope: envelope,
      );

  final VerificationOutcome outcome;

  /// Only the claims the holder disclosed, each verified against the issuer's
  /// signed digests. Empty unless the presentation is valid.
  final Map<String, Object?> claims;

  /// The credential type, when the disclosed claims identify it; null if they
  /// do not (for example only `photo_hash` was disclosed).
  final CredentialType? credentialType;

  /// The verified credential metadata (`jti`, expiry, Status List entry).
  final CredentialEnvelope? envelope;

  bool get isValid => outcome.isValid;
  VerificationFailure? get failure => outcome.failure;
}

/// Runs the complete SD-JWT+KB verification pipeline, in the order the
/// assignment specifies:
///
/// 1. issuer signature (trusted key by `kid`, `typ`, algorithm);
/// 2. every revealed disclosure matches a signed digest;
/// 3. the holder's Key Binding JWT against the credential's `cnf.jwk`,
///    including `sd_hash`;
/// 4. the proof's audience and freshness (with a clock-skew allowance);
/// 5. the credential's validity period (`iat` with skew, `exp`);
/// 6. its revocation status in a signed, fresh Status List.
class PresentationVerifier {
  PresentationVerifier({
    Clock clock = const SystemClock(),
    KeyBindingFreshnessPolicy? freshnessPolicy,
    PresentationProofVerifier? proofVerifier,
    StatusListVerifier? statusListVerifier,
    this.credentialClockSkew = const Duration(seconds: 30),
  })  : clock = clock,
        freshnessPolicy = freshnessPolicy ?? KeyBindingFreshnessPolicy(),
        proofVerifier = proofVerifier ??
            PresentationProofVerifier(
              issuerJwtVerifier: IssuerJwtVerifier(clock: clock),
            ),
        statusListVerifier =
            statusListVerifier ?? StatusListVerifier(clock: clock);

  final Clock clock;
  final KeyBindingFreshnessPolicy freshnessPolicy;
  final PresentationProofVerifier proofVerifier;
  final StatusListVerifier statusListVerifier;

  /// How far in the future a credential's `iat` may be (step 5).
  final Duration credentialClockSkew;

  /// Verifies a presentation and returns the outcome only.
  Future<VerificationOutcome> verify({
    required String compactPresentation,
    required Iterable<Map<String, Object?>> trustedIssuerKeys,
    required String expectedIssuer,
    required String expectedAudience,
    required String? compactStatusListJwt,
    required DateTime? statusListRetrievedAt,
    Iterable<Map<String, Object?>>? trustedStatusListKeys,
    Set<String> requiredClaimNames = const {},
  }) async =>
      (await verifyPresentation(
        compactPresentation: compactPresentation,
        trustedIssuerKeys: trustedIssuerKeys,
        expectedIssuer: expectedIssuer,
        expectedAudience: expectedAudience,
        compactStatusListJwt: compactStatusListJwt,
        statusListRetrievedAt: statusListRetrievedAt,
        trustedStatusListKeys: trustedStatusListKeys,
        requiredClaimNames: requiredClaimNames,
      ))
          .outcome;

  /// Verifies a presentation and, when valid, returns the verified disclosed
  /// claims, the credential type, and its metadata for the gate to act on.
  Future<PresentationVerificationResult> verifyPresentation({
    required String compactPresentation,
    required Iterable<Map<String, Object?>> trustedIssuerKeys,
    required String expectedIssuer,
    required String expectedAudience,
    required String? compactStatusListJwt,
    required DateTime? statusListRetrievedAt,
    Iterable<Map<String, Object?>>? trustedStatusListKeys,
    Set<String> requiredClaimNames = const {},
  }) async {
    if (expectedAudience.isEmpty) {
      return PresentationVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    }

    final issuerKeys = trustedIssuerKeys.toList(growable: false);
    final statusKeys =
        trustedStatusListKeys?.toList(growable: false) ?? issuerKeys;

    // Steps 1-3.
    final proofResult = await proofVerifier.verify(
      compactPresentation: compactPresentation,
      trustedIssuerKeys: issuerKeys,
      expectedIssuer: expectedIssuer,
      requiredClaimNames: requiredClaimNames,
    );
    if (!proofResult.isValid) {
      return PresentationVerificationResult.invalid(
        proofResult.outcome.failure!,
      );
    }
    final proof = proofResult.verifiedProof!;

    // Step 4.
    final keyBindingClaims = proof.keyBindingJwt.claims;
    if (keyBindingClaims['aud'] != expectedAudience) {
      return PresentationVerificationResult.invalid(
        VerificationFailure.wrongAudience,
      );
    }
    final issuedAt = keyBindingClaims['iat'];
    if (issuedAt is! int) {
      return PresentationVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    }
    final now = clock.now();
    final nowSeconds = now.toUtc().millisecondsSinceEpoch ~/ 1000;
    final earliestAllowed = nowSeconds - freshnessPolicy.maxAge.inSeconds;
    final latestAllowed =
        nowSeconds + freshnessPolicy.allowedFutureSkew.inSeconds;
    if (issuedAt < earliestAllowed || issuedAt > latestAllowed) {
      return PresentationVerificationResult.invalid(
        VerificationFailure.staleProof,
      );
    }

    // Step 5.
    final envelope = proof.issuerJwt.envelope;
    final validity = validityFailure(
      envelope,
      now: now,
      allowedFutureSkew: credentialClockSkew,
    );
    if (validity != null) {
      return PresentationVerificationResult.invalid(validity);
    }

    // Step 6.
    final statusOutcome = await statusListVerifier.verify(
      compactStatusListJwt: compactStatusListJwt,
      retrievedAt: statusListRetrievedAt,
      trustedKeys: statusKeys,
      expectedIssuer: expectedIssuer,
      expectedStatusListUri: envelope.statusListUri,
      statusIndex: envelope.statusListIndex,
    );
    if (!statusOutcome.isValid) {
      return PresentationVerificationResult.invalid(statusOutcome.failure!);
    }

    return PresentationVerificationResult.valid(
      claims: {
        for (final disclosure in proof.presentation.disclosures)
          disclosure.claimName: disclosure.claimValue,
      },
      envelope: envelope,
    );
  }
}
