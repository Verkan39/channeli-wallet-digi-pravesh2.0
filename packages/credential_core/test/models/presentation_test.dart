import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('Presentation', () {
    final presentation = Presentation(
      issuerSignedJwt: 'issuer.jwt.signature',
      disclosures: const [
        Disclosure(
          salt: 'salt-1',
          claimName: 'role',
          claimValue: 'Student',
        ),
      ],
      keyBindingJwt: 'holder.jwt.signature',
    );

    test('serializes and parses the selected disclosures', () {
      final parsed = Presentation.fromJson(presentation.toJson());

      expect(parsed.issuerSignedJwt, presentation.issuerSignedJwt);
      expect(
        parsed.disclosures.single.toJson(),
        presentation.disclosures.single.toJson(),
      );
      expect(parsed.keyBindingJwt, presentation.keyBindingJwt);
    });

    test('rejects absent tokens and malformed disclosures', () {
      expect(
        () => Presentation.fromJson({
          'issuer_signed_jwt': '',
          'disclosures': <Object?>[],
          'key_binding_jwt': 'holder.jwt.signature',
        }),
        throwsFormatException,
      );
      expect(
        () => Presentation.fromJson({
          'issuer_signed_jwt': 'issuer.jwt.signature',
          'disclosures': <Object?>['not-an-object'],
          'key_binding_jwt': 'holder.jwt.signature',
        }),
        throwsFormatException,
      );
    });
  });
}
