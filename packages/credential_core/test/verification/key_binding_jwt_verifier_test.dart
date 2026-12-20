import 'dart:convert';
import 'dart:io';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

final _vectors = Directory('test/vectors');

void main() {
  test('rejects a valid holder proof when cnf.jwk is a different key',
      () async {
    final presentation = Presentation.parseCompactSerialization(
      _readVectorText('presentation_sd_jwt_kb.txt'),
    );
    final correctHolderPublicJwk = _readVectorJson('device_public_jwk.json');
    final mismatchedHolderPublicJwk = _publicJwk(JsonWebKey.generate('ES256'));
    const verifier = KeyBindingJwtVerifier();

    final correctKeyResult = await verifier.verify(
      presentation: presentation,
      holderPublicJwk: correctHolderPublicJwk,
    );
    final mismatchedKeyResult = await verifier.verify(
      presentation: presentation,
      holderPublicJwk: mismatchedHolderPublicJwk,
    );

    expect(correctKeyResult.isValid, isTrue);
    expect(
      mismatchedKeyResult.outcome.failure,
      VerificationFailure.invalidKeyBindingProof,
    );
  });
}

String _readVectorText(String name) =>
    File('${_vectors.path}/$name').readAsStringSync().trim();

Map<String, Object?> _readVectorJson(String name) =>
    (jsonDecode(_readVectorText(name)) as Map).cast<String, Object?>();

Map<String, Object?> _publicJwk(JsonWebKey key) {
  final jwk = Map<String, Object?>.from(key.toJson())..remove('d');
  jwk.remove('key_ops');
  jwk['x'] = (jwk['x']! as String).replaceAll('=', '');
  jwk['y'] = (jwk['y']! as String).replaceAll('=', '');
  return jwk;
}
