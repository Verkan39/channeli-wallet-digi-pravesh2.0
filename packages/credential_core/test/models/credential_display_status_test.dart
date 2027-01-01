import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

final _now = DateTime.utc(2027, 1, 1, 12);

CredentialDisplayStatus _status(Duration untilExpiry, {bool revoked = false}) =>
    credentialDisplayStatus(
      expiresAt: _now.add(untilExpiry),
      now: _now,
      revoked: revoked,
    );

void main() {
  group('credentialDisplayStatus', () {
    test('is valid well before expiry', () {
      expect(_status(const Duration(days: 20)), CredentialDisplayStatus.valid);
    });

    test('is expiring soon within seven days, inclusive', () {
      expect(
        _status(const Duration(days: 7)),
        CredentialDisplayStatus.expiringSoon,
      );
      expect(
        _status(const Duration(days: 7, seconds: 1)),
        CredentialDisplayStatus.valid,
      );
      expect(
        _status(const Duration(seconds: 1)),
        CredentialDisplayStatus.expiringSoon,
      );
    });

    test('is expired at and after the expiry time', () {
      expect(_status(Duration.zero), CredentialDisplayStatus.expired);
      expect(
          _status(const Duration(days: -1)), CredentialDisplayStatus.expired);
    });

    test('shows revoked even if otherwise valid or expired', () {
      expect(
        _status(const Duration(days: 20), revoked: true),
        CredentialDisplayStatus.revoked,
      );
      expect(
        _status(const Duration(days: -1), revoked: true),
        CredentialDisplayStatus.revoked,
      );
    });

    test('accepts a custom window', () {
      expect(
        credentialDisplayStatus(
          expiresAt: _now.add(const Duration(days: 10)),
          now: _now,
          expiringSoonWithin: const Duration(days: 14),
        ),
        CredentialDisplayStatus.expiringSoon,
      );
    });
  });
}
