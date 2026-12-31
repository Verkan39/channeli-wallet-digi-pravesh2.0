import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

// RFC 7515 Appendix A.3 test key. The expected thumbprint was computed
// independently with Python's hashlib over the RFC 7638 canonical form
// {"crv":"P-256","kty":"EC","x":"...","y":"..."}.
const _x = 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU';
const _y = 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0';
const _expectedThumbprint = 'oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U';

void main() {
  group('jwkThumbprint', () {
    test('matches an independently computed RFC 7638 value', () {
      expect(
        jwkThumbprint({'kty': 'EC', 'crv': 'P-256', 'x': _x, 'y': _y}),
        _expectedThumbprint,
      );
    });

    test('matches the published issuer key and equals its kid', () {
      final jwk = readVectorJson('keys/issuer_public_jwk.json');

      expect(jwkThumbprint(jwk), _expectedThumbprint);
      expect(jwk['kid'], _expectedThumbprint);
    });

    test('gives the published device key a different thumbprint', () {
      expect(
        jwkThumbprint(readVectorJson('keys/device_public_jwk.json')),
        isNot(_expectedThumbprint),
      );
    });

    test('ignores non-required members such as kid, alg, and use', () {
      expect(
        jwkThumbprint({
          'kid': 'some-key-id',
          'use': 'sig',
          'alg': 'ES256',
          'kty': 'EC',
          'crv': 'P-256',
          'x': _x,
          'y': _y,
        }),
        _expectedThumbprint,
      );
    });

    test('does not depend on member order in the input map', () {
      expect(
        jwkThumbprint({'y': _y, 'x': _x, 'crv': 'P-256', 'kty': 'EC'}),
        _expectedThumbprint,
      );
    });

    test('distinguishes different keys', () {
      final other = JsonWebKey.generate('ES256').toJson();
      final otherPublic = {
        'kty': 'EC',
        'crv': 'P-256',
        'x': (other['x'] as String).replaceAll('=', ''),
        'y': (other['y'] as String).replaceAll('=', ''),
      };

      expect(jwkThumbprint(otherPublic), isNot(_expectedThumbprint));
      expect(jwkThumbprint(otherPublic), hasLength(43));
    });

    test('rejects a JWK containing private key material', () {
      expect(
        () => jwkThumbprint({
          'kty': 'EC',
          'crv': 'P-256',
          'x': _x,
          'y': _y,
          'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
        }),
        throwsArgumentError,
      );
    });

    test('rejects non-EC and non-P-256 keys', () {
      expect(
        () => jwkThumbprint({'kty': 'RSA', 'n': 'abc', 'e': 'AQAB'}),
        throwsArgumentError,
      );
      expect(
        () => jwkThumbprint({'kty': 'EC', 'crv': 'P-384', 'x': _x, 'y': _y}),
        throwsArgumentError,
      );
    });

    test('rejects missing or malformed coordinates', () {
      final cases = <Map<String, Object?>>[
        {'kty': 'EC', 'crv': 'P-256', 'x': _x},
        {'kty': 'EC', 'crv': 'P-256', 'x': _x, 'y': 42},
        {'kty': 'EC', 'crv': 'P-256', 'x': '$_x=', 'y': _y},
        {'kty': 'EC', 'crv': 'P-256', 'x': _x.substring(4), 'y': _y},
        {'kty': 'EC', 'crv': 'P-256', 'x': _x, 'y': _y.replaceAll('_', '/')},
      ];
      for (final jwk in cases) {
        expect(() => jwkThumbprint(jwk), throwsArgumentError, reason: '$jwk');
      }
    });
  });
}
