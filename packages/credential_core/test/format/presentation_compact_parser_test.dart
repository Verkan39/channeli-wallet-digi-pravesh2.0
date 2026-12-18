import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

const _issuerJwt = 'aGVhZGVy.cGF5bG9hZA.c2ln';
const _keyBindingJwt = 'a2JoZWFkZXI.a2JwYXlsb2Fk.a2JzaWc';

void main() {
  group('Presentation compact parser', () {
    final encodedDisclosure = const SdJwtDisclosureCodec()
        .encode(const Disclosure(
          salt: 'c2FsdA',
          claimName: 'role',
          claimValue: 'Student',
        ));

    test('parses and preserves a selected disclosure', () {
      final compact = '$_issuerJwt~${encodedDisclosure.encoded}~$_keyBindingJwt';

      final presentation = Presentation.parseCompactSerialization(compact);

      expect(presentation.issuerSignedJwt, _issuerJwt);
      expect(presentation.keyBindingJwt, _keyBindingJwt);
      expect(presentation.disclosures, hasLength(1));
      expect(presentation.disclosures.single.claimName, 'role');
      expect(presentation.disclosures.single.claimValue, 'Student');
      expect(presentation.encodedDisclosures, [encodedDisclosure.encoded]);
      expect(presentation.toCompactSerialization(), compact);
    });

    test('parses a presentation with no disclosures', () {
      final compact = '$_issuerJwt~$_keyBindingJwt';

      final presentation = Presentation.parseCompactSerialization(compact);

      expect(presentation.disclosures, isEmpty);
      expect(presentation.toCompactSerialization(), compact);
    });

    test('rejects missing, empty, or malformed compact components', () {
      final malformedPresentations = [
        '',
        _issuerJwt,
        '$_issuerJwt~',
        '$_issuerJwt~~$_keyBindingJwt',
        'a.b.c~$_keyBindingJwt',
        '$_issuerJwt~not*base64~$_keyBindingJwt',
        '$_issuerJwt~${encodedDisclosure.encoded}~not.a.jwt',
      ];

      for (final compact in malformedPresentations) {
        expect(
          () => Presentation.parseCompactSerialization(compact),
          throwsFormatException,
          reason: 'Expected malformed presentation to fail: $compact',
        );
      }
    });
  });
}
