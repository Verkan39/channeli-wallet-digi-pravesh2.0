import 'dart:convert';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

// RFC 7515 Appendix A.3 test key; private material is used only in this test.
const _privateJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
  'alg': 'ES256',
};

const _publicJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
};

({Uint8List input, Uint8List signature}) _signedInput() {
  final key = JsonWebKey.fromJson(Map<String, dynamic>.from(_privateJwk));
  final builder = JsonWebSignatureBuilder()
    ..stringContent = 'signed test payload'
    ..addRecipient(key, algorithm: 'ES256');
  final parts = builder.build().toCompactSerialization().split('.');
  return (
    input: Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}')),
    signature: Uint8List.fromList(
      base64Url.decode(parts[2].padRight((parts[2].length + 3) ~/ 4 * 4, '=')),
    ),
  );
}

void main() {
  group('JoseEs256JwsVerifier', () {
    const verifier = JoseEs256JwsVerifier();

    test('accepts a valid ES256 JWS signature', () async {
      final signed = _signedInput();

      final valid = await verifier.verify(
        signingInput: signed.input,
        signature: signed.signature,
        algorithm: 'ES256',
        publicKeyJwk: _publicJwk,
      );

      expect(valid, isTrue);
    });

    test('rejects unsupported algorithms and private JWK material', () async {
      const signingInput = 'a.b';
      final args = {
        'signingInput': Uint8List.fromList(ascii.encode(signingInput)),
        'signature': Uint8List(64),
        'publicKeyJwk': _publicJwk,
      };

      expect(
        await verifier.verify(
          signingInput: args['signingInput']! as Uint8List,
          signature: args['signature']! as Uint8List,
          algorithm: 'none',
          publicKeyJwk: args['publicKeyJwk']! as Map<String, Object?>,
        ),
        isFalse,
      );
      expect(
        await verifier.verify(
          signingInput: args['signingInput']! as Uint8List,
          signature: args['signature']! as Uint8List,
          algorithm: 'ES256',
          publicKeyJwk: {..._publicJwk, 'd': 'private'},
        ),
        isFalse,
      );
    });
  });
}
