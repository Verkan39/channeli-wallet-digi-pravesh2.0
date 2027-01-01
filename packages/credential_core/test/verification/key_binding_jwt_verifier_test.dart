import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/keys.dart';
import '../support/test_vectors.dart';

void main() {
  test('rejects a valid holder proof when cnf.jwk is a different key',
      () async {
    final presentation = Presentation.parseCompactSerialization(
      readVectorText('valid/presentation_student_minimal.txt'),
    );
    final correctHolderPublicJwk =
        readVectorJson('keys/device_public_jwk.json');
    final mismatchedHolderPublicJwk = _publicJwk(generateP256Key());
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
