import '../format/sd_jwt.dart';
import '../format/sd_jwt_disclosure_codec.dart';
import '../models/presentation.dart';
import '../models/verification_outcome.dart';
import 'issuer_jwt_verifier.dart';
import 'key_binding_jwt_verifier.dart';
import 'sd_jwt_disclosure_verifier.dart';

/// A presentation whose issuer signature, disclosures, holder signature, and
/// `sd_hash` have been verified. Audience, freshness, and status checks remain
/// necessary before accepting the presentation.
class VerifiedPresentationProof {
  VerifiedPresentationProof({
    required this.presentation,
    required this.issuerJwt,
    required this.keyBindingJwt,
  });

  final Presentation presentation;
  final VerifiedIssuerJwt issuerJwt;
  final VerifiedKeyBindingJwt keyBindingJwt;
}

/// Result of verifying the cryptographic prefix of an SD-JWT+KB presentation.
class PresentationProofVerificationResult {
  const PresentationProofVerificationResult._({
    required this.outcome,
    this.verifiedProof,
  });

  factory PresentationProofVerificationResult.valid(
    VerifiedPresentationProof proof,
  ) =>
      PresentationProofVerificationResult._(
        outcome: const VerificationOutcome.valid(),
        verifiedProof: proof,
      );

  factory PresentationProofVerificationResult.invalid(
    VerificationFailure failure,
  ) =>
      PresentationProofVerificationResult._(
        outcome: VerificationOutcome.invalid(failure),
      );

  final VerificationOutcome outcome;
  final VerifiedPresentationProof? verifiedProof;

  bool get isValid => outcome.isValid;
}

/// Runs issuer, disclosure, and holder-proof checks in order.
///
/// A successful result is only a verified cryptographic prefix. Callers must
/// still check the Key Binding JWT audience and freshness and the credential
/// status before accepting the presentation.
class PresentationProofVerifier {
  const PresentationProofVerifier({
    this.issuerJwtVerifier = const IssuerJwtVerifier(),
    this.disclosureVerifier = const SdJwtDisclosureVerifier(),
    this.keyBindingJwtVerifier = const KeyBindingJwtVerifier(),
  });

  final IssuerJwtVerifier issuerJwtVerifier;
  final SdJwtDisclosureVerifier disclosureVerifier;
  final KeyBindingJwtVerifier keyBindingJwtVerifier;

  Future<PresentationProofVerificationResult> verify({
    required String compactPresentation,
    required Iterable<Map<String, Object?>> trustedIssuerKeys,
    required String expectedIssuer,
    Set<String> requiredClaimNames = const {},
  }) async {
    late final Presentation presentation;
    try {
      presentation = Presentation.parseCompactSerialization(
        compactPresentation,
      );
    } on FormatException {
      return PresentationProofVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    } on ArgumentError {
      return PresentationProofVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    }

    // Expiry is checked by PresentationVerifier after the holder proof and
    // its freshness, in the order the assignment specifies.
    final issuerResult = await issuerJwtVerifier.verify(
      compactJwt: presentation.issuerSignedJwt,
      trustedKeys: trustedIssuerKeys,
      expectedIssuer: expectedIssuer,
      checkValidityPeriod: false,
    );
    if (!issuerResult.isValid) {
      return PresentationProofVerificationResult.invalid(
        issuerResult.outcome.failure!,
      );
    }
    final verifiedIssuerJwt = issuerResult.verifiedJwt!;

    late final SdJwt presentedSdJwt;
    try {
      final disclosures = presentation.encodedDisclosures
          .map(const SdJwtDisclosureCodec().parseAndDigest)
          .toList(growable: false);
      presentedSdJwt = SdJwt(
        issuerSignedJwt: presentation.issuerSignedJwt,
        disclosures: disclosures,
      );
    } on FormatException {
      return PresentationProofVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    }

    final disclosureOutcome = disclosureVerifier.verify(
      sdJwt: presentedSdJwt,
      verifiedIssuerClaims: verifiedIssuerJwt.claims,
      requiredClaimNames: requiredClaimNames,
    );
    if (!disclosureOutcome.isValid) {
      return PresentationProofVerificationResult.invalid(
        disclosureOutcome.failure!,
      );
    }

    final holderProofResult = await keyBindingJwtVerifier.verify(
      presentation: presentation,
      holderPublicJwk: verifiedIssuerJwt.envelope.holderKeyJwk,
    );
    if (!holderProofResult.isValid) {
      return PresentationProofVerificationResult.invalid(
        holderProofResult.outcome.failure!,
      );
    }

    return PresentationProofVerificationResult.valid(
      VerifiedPresentationProof(
        presentation: presentation,
        issuerJwt: verifiedIssuerJwt,
        keyBindingJwt: holderProofResult.verifiedJwt!,
      ),
    );
  }
}
