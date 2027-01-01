import 'dart:convert';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

final _devicePublic = readVectorJson('keys/device_public_jwk.json');
final _devicePrivate = readVectorJson('keys/device_test_private_jwk.json');
final _now = DateTime.utc(2026, 12, 20, 12);

void main() {
  group('EnrolmentProofBuilder', () {
    test('builds a signed enrol+jwt with the public key in its header',
        () async {
      final proof = await _builder().build(
        audience: 'https://issuer.example',
        nonce: 'server-nonce',
      );
      final parts = proof.split('.');

      expect(_decode(parts[0]), {
        'typ': 'enrol+jwt',
        'alg': 'ES256',
        'jwk': {
          'kty': 'EC',
          'crv': 'P-256',
          'x': _devicePublic['x'],
          'y': _devicePublic['y'],
        },
      });
      expect(_decode(parts[1]), {
        'aud': 'https://issuer.example',
        'nonce': 'server-nonce',
        'iat': _now.millisecondsSinceEpoch ~/ 1000,
      });
      expect(await _verifies(proof, _devicePublic), isTrue);
    });

    test('copies only public members even if the signer exposes more',
        () async {
      final proof = await _builder(
        publicJwk: {..._devicePublic, 'kid': 'device-1', 'use': 'sig'},
      ).build(audience: 'a', nonce: 'n');

      final jwk = (_decode(proof.split('.')[0])['jwk'] as Map).keys.toSet();
      expect(jwk, {'kty', 'crv', 'x', 'y'});
    });

    test('refuses a signer whose public key is actually private', () async {
      await expectLater(
        _builder(publicJwk: _devicePrivate).build(audience: 'a', nonce: 'n'),
        throwsArgumentError,
      );
    });

    test('refuses empty audience or nonce', () async {
      await expectLater(
        _builder().build(audience: '', nonce: 'n'),
        throwsArgumentError,
      );
      await expectLater(
        _builder().build(audience: 'a', nonce: ''),
        throwsArgumentError,
      );
    });

    test('the published valid proof is well-formed and verifies', () async {
      final manifest = readVectorJson('enrolment/manifest.json');
      final proof = readVectorText(manifest['valid'] as String);
      final payload = _decode(proof.split('.')[1]);

      expect(payload['aud'], manifest['audience']);
      expect(payload['nonce'], manifest['nonce']);
      expect(await _verifies(proof, _devicePublic), isTrue);
    });
  });
}

EnrolmentProofBuilder _builder({Map<String, Object?>? publicJwk}) =>
    EnrolmentProofBuilder(
      signer: _Signer(publicJwk ?? _devicePublic),
      clock: _FixedClock(_now),
    );

Future<bool> _verifies(String jws, Map<String, Object?> jwk) {
  final parts = jws.split('.');
  return const JoseEs256JwsVerifier().verify(
    signingInput: Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}')),
    signature:
        Uint8List.fromList(base64Url.decode(base64Url.normalize(parts[2]))),
    algorithm: 'ES256',
    publicKeyJwk: {
      'kty': jwk['kty'],
      'crv': jwk['crv'],
      'x': jwk['x'],
      'y': jwk['y'],
    },
  );
}

Map<String, Object?> _decode(String segment) =>
    (jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(segment))))
            as Map)
        .cast<String, Object?>();

class _Signer implements HolderKeySigner {
  _Signer(this.publicKeyJwk);

  final _key = JsonWebKey.fromJson(Map<String, dynamic>.from(_devicePrivate));

  @override
  final Map<String, Object?> publicKeyJwk;

  @override
  String get algorithm => 'ES256';

  @override
  Future<Uint8List> sign(Uint8List input) async =>
      Uint8List.fromList(_key.sign(input, algorithm: 'ES256'));
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
