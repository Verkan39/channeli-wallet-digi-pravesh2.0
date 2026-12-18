import 'dart:convert';

import 'package:credential_core/credential_core.dart';
import 'package:crypto/crypto.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

void main() {
  test('rejects a valid holder proof when cnf.jwk is a different key',
      () async {
    final holderSigningKey = JsonWebKey.generate('ES256');
    final otherKey = JsonWebKey.generate('ES256');
    final correctHolderPublicJwk = _publicJwk(holderSigningKey);
    final mismatchedHolderPublicJwk = _publicJwk(otherKey);
    final disclosure = const SdJwtDisclosureCodec().encode(
      const Disclosure(
        salt: 'test-salt',
        claimName: 'role',
        claimValue: 'Student',
      ),
    );
    final sdJwt = SdJwt(
      issuerSignedJwt: 'aGVhZGVy.cGF5bG9hZA.c2ln',
      disclosures: [disclosure],
    );
    final sdHash = base64Url
        .encode(
          sha256.convert(ascii.encode(sdJwt.toCompactSerialization())).bytes,
        )
        .replaceAll('=', '');
    final keyBindingBuilder = JsonWebSignatureBuilder()
      ..setProtectedHeader('typ', 'kb+jwt')
      ..setProtectedHeader('alg', 'ES256')
      ..jsonContent = {
        'sd_hash': sdHash,
        'aud': 'digipravesh://verifier',
        'iat': DateTime.utc(2026, 12, 19, 12).millisecondsSinceEpoch ~/ 1000,
      }
      ..addRecipient(holderSigningKey, algorithm: 'ES256');
    final presentation = Presentation.fromSelectedDisclosures(
      issuerSignedJwt: sdJwt.issuerSignedJwt,
      selectedDisclosures: [disclosure],
      keyBindingJwt: keyBindingBuilder.build().toCompactSerialization(),
    );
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

Map<String, Object?> _publicJwk(JsonWebKey key) {
  final jwk = Map<String, Object?>.from(key.toJson())..remove('d');
  jwk.remove('key_ops');
  jwk['x'] = (jwk['x']! as String).replaceAll('=', '');
  jwk['y'] = (jwk['y']! as String).replaceAll('=', '');
  return jwk;
}
