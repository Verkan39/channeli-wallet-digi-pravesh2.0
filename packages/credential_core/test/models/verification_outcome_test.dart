import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('VerificationOutcome', () {
    test('round-trips a valid result', () {
      const outcome = VerificationOutcome.valid();

      expect(VerificationOutcome.fromJson(outcome.toJson()).isValid, isTrue);
    });

    test('round-trips a failure result', () {
      const outcome = VerificationOutcome.invalid(VerificationFailure.revoked);

      final parsed = VerificationOutcome.fromJson(outcome.toJson());
      expect(parsed.isValid, isFalse);
      expect(parsed.failure, VerificationFailure.revoked);
    });

    test('rejects inconsistent and unknown outcomes', () {
      expect(
        () => VerificationOutcome.fromJson({
          'valid': true,
          'failure': 'revoked',
        }),
        throwsFormatException,
      );
      expect(
        () => VerificationOutcome.fromJson({
          'valid': false,
          'failure': 'not-a-known-failure',
        }),
        throwsFormatException,
      );
    });
  });
}
