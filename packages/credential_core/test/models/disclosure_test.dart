import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('Disclosure', () {
    test('serializes and parses a claim disclosure', () {
      const disclosure = Disclosure(
        salt: 'fresh-random-salt',
        claimName: 'branch',
        claimValue: 'Computer Science',
      );

      expect(
        Disclosure.fromJson(disclosure.toJson()).toJson(),
        disclosure.toJson(),
      );
    });

    test('allows an explicitly null claim value', () {
      const disclosure = Disclosure(
        salt: 'salt',
        claimName: 'optional_claim',
        claimValue: null,
      );

      expect(Disclosure.fromJson(disclosure.toJson()).claimValue, isNull);
    });

    test('rejects missing or invalid required fields', () {
      expect(
        () => Disclosure.fromJson({'salt': 'salt', 'claim': 'branch'}),
        throwsFormatException,
      );
      expect(
        () => Disclosure.fromJson(
          {'salt': 'salt', 'claim': '', 'value': 'CSE'},
        ),
        throwsFormatException,
      );
    });
  });
}
