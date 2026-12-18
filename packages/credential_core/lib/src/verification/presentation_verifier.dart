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

/// Runs the complete SD-JWT+KB verification pipeline through status checking.
class PresentationVerifier {
  PresentationVerifier({
    Clock clock = const SystemClock(),
    KeyBindingFreshnessPolicy? freshnessPolicy,
    PresentationProofVerifier? proofVerifier,
    StatusListVerifier? statusListVerifier,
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

  Future<VerificationOutcome> verify({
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
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }

    final issuerKeys = trustedIssuerKeys.toList(growable: false);
    final statusKeys =
        trustedStatusListKeys?.toList(growable: false) ?? issuerKeys;
    final proofResult = await proofVerifier.verify(
      compactPresentation: compactPresentation,
      trustedIssuerKeys: issuerKeys,
      expectedIssuer: expectedIssuer,
      requiredClaimNames: requiredClaimNames,
    );
    if (!proofResult.isValid) return proofResult.outcome;

    final keyBindingClaims = proofResult.verifiedProof!.keyBindingJwt.claims;
    if (keyBindingClaims['aud'] != expectedAudience) {
      return const VerificationOutcome.invalid(
        VerificationFailure.wrongAudience,
      );
    }
    final issuedAt = keyBindingClaims['iat'];
    if (issuedAt is! int) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }
    final nowSeconds = clock.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    final earliestAllowed = nowSeconds - freshnessPolicy.maxAge.inSeconds;
    final latestAllowed =
        nowSeconds + freshnessPolicy.allowedFutureSkew.inSeconds;
    if (issuedAt < earliestAllowed || issuedAt > latestAllowed) {
      return const VerificationOutcome.invalid(VerificationFailure.staleProof);
    }

    final issuerJwt = proofResult.verifiedProof!.issuerJwt;
    final statusOutcome = await statusListVerifier.verify(
      compactStatusListJwt: compactStatusListJwt,
      retrievedAt: statusListRetrievedAt,
      trustedKeys: statusKeys,
      expectedIssuer: expectedIssuer,
      expectedStatusListUri: issuerJwt.envelope.statusListUri,
      statusIndex: issuerJwt.envelope.statusListIndex,
    );
    return statusOutcome;
  }
}
