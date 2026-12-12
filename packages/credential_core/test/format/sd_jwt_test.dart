import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('SdJwt compact serialization', () {
    test('serializes and parses the issuer JWT with no disclosures', () {
      final sdJwt = SdJwt(
        issuerSignedJwt: 'issuer.jwt.signature',
        disclosures: const [],
      );

      final compact = sdJwt.toCompactSerialization();
      final parsed = SdJwt.parse(compact);

      expect(compact, 'issuer.jwt.signature~');
      expect(parsed.issuerSignedJwt, 'issuer.jwt.signature');
      expect(parsed.disclosures, isEmpty);
    });

    test('serializes and parses issuer JWT with encoded disclosures', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );
      final disclosures = await codec.createAll(
        claims: const {'role': 'Student', 'branch': 'CSE'},
        credentialType: CredentialType.student,
      );
      final sdJwt = SdJwt(
        issuerSignedJwt: 'issuer.jwt.signature',
        disclosures: disclosures,
      );

      final compact = sdJwt.toCompactSerialization();
      final parsed = SdJwt.parse(compact);

      expect(
        compact,
        'issuer.jwt.signature~${disclosures[0].encoded}~'
        '${disclosures[1].encoded}~',
      );
      expect(parsed.issuerSignedJwt, sdJwt.issuerSignedJwt);
      expect(
        parsed.disclosures.map((item) => item.encoded),
        disclosures.map((item) => item.encoded),
      );
      expect(
        parsed.disclosures.map((item) => item.disclosure.claimName),
        ['role', 'branch'],
      );
      expect(
        parsed.disclosures.map((item) => item.digest),
        disclosures.map((item) => item.digest),
      );
    });

    test('requires the final delimiter for a bare SD-JWT', () {
      expect(
        () => SdJwt.parse('issuer.jwt.signature'),
        throwsFormatException,
      );
    });

    test('rejects empty disclosure components', () {
      expect(
        () => SdJwt.parse('issuer.jwt.signature~~'),
        throwsFormatException,
      );
    });

    test('rejects malformed JWT and disclosure components', () {
      expect(() => SdJwt.parse('not-a-jwt~'), throwsFormatException);
      expect(
        () => SdJwt.parse('issuer.jwt.signature~not*base64url~'),
        throwsFormatException,
      );
    });
  });
}

class _SequenceRandomSource implements SecureRandomSource {
  var _sequence = 0;

  @override
  Future<Uint8List> nextBytes(int length) async {
    final start = _sequence++ * length;
    return Uint8List.fromList(
      List<int>.generate(length, (index) => (start + index) % 256),
    );
  }
}
