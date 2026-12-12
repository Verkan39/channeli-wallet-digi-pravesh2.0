import '../format/sd_jwt.dart';
import '../models/verification_outcome.dart';

/// Checks presented SD-JWT disclosures against claims from a verified issuer JWT.
///
/// The caller must first verify the issuer JWT signature. A missing disclosure
/// is valid for selective disclosure unless its claim is in
/// [requiredClaimNames]. Every supplied disclosure must match a digest in the
/// issuer-signed `_sd` claim.
class SdJwtDisclosureVerifier {
  const SdJwtDisclosureVerifier();

  VerificationOutcome verify({
    required SdJwt sdJwt,
    required Map<String, Object?> verifiedIssuerClaims,
    Set<String> requiredClaimNames = const {},
  }) {
    final digestAlgorithm = verifiedIssuerClaims['_sd_alg'];
    if (digestAlgorithm != 'sha-256') {
      return const VerificationOutcome.invalid(
        VerificationFailure.disclosureMismatch,
      );
    }

    final rawDigests = verifiedIssuerClaims['_sd'];
    if (rawDigests is! List || rawDigests.any((value) => value is! String)) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }
    final signedDigests = rawDigests.cast<String>();
    if (signedDigests.toSet().length != signedDigests.length) {
      return const VerificationOutcome.invalid(
        VerificationFailure.disclosureMismatch,
      );
    }

    final presentedDigests = <String>{};
    final presentedClaimNames = <String>{};
    for (final disclosure in sdJwt.disclosures) {
      if (!signedDigests.contains(disclosure.digest) ||
          !presentedDigests.add(disclosure.digest) ||
          !presentedClaimNames.add(disclosure.disclosure.claimName)) {
        return const VerificationOutcome.invalid(
          VerificationFailure.disclosureMismatch,
        );
      }
    }

    if (!presentedClaimNames.containsAll(requiredClaimNames)) {
      return const VerificationOutcome.invalid(
        VerificationFailure.disclosureMismatch,
      );
    }
    return const VerificationOutcome.valid();
  }
}
