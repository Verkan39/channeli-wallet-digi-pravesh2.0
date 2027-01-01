/// Machine-readable reasons a credential or presentation may fail checks.
enum VerificationFailure {
  malformed,
  unknownIssuer,
  unknownKey,
  unsupportedAlgorithm,
  invalidSignature,
  notYetValid,
  disclosureMismatch,
  invalidKeyBindingProof,
  wrongAudience,
  staleProof,
  expired,
  revoked,
  statusUnavailable,
  staleStatusList,
  holderKeyMismatch,
}

/// The result of verifying a credential or presentation.
class VerificationOutcome {
  const VerificationOutcome._({required this.isValid, this.failure});

  const VerificationOutcome.valid() : this._(isValid: true);

  const VerificationOutcome.invalid(VerificationFailure failure)
      : this._(isValid: false, failure: failure);

  final bool isValid;
  final VerificationFailure? failure;

  Map<String, Object?> toJson() => {
        'valid': isValid,
        if (failure != null) 'failure': failure!.name,
      };

  factory VerificationOutcome.fromJson(Map<String, Object?> json) {
    final valid = json['valid'];
    if (valid is! bool) {
      throw const FormatException('"valid" must be a boolean.');
    }
    final rawFailure = json['failure'];
    if (valid) {
      if (rawFailure != null) {
        throw const FormatException(
          'A valid result must not include a failure code.',
        );
      }
      return const VerificationOutcome.valid();
    }
    if (rawFailure is! String) {
      throw const FormatException(
          'An invalid result must include a failure code.');
    }
    for (final failure in VerificationFailure.values) {
      if (failure.name == rawFailure) {
        return VerificationOutcome.invalid(failure);
      }
    }
    throw FormatException('Unknown verification failure "$rawFailure".');
  }
}
