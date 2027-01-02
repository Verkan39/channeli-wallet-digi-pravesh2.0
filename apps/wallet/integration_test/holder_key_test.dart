// Runs on a real phone against the Android Keystore:
//   flutter test integration_test --flavor stage -d <device>
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:channeli_wallet/keys/holder_key.dart';
import 'package:channeli_wallet/keys/key_encoding.dart';
import 'package:credential_core/credential_core.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const _authAlias = 'channeli_wallet_it_auth';
const _bulkAlias = 'channeli_wallet_it_bulk';

/// Keys × signatures for the bulk test. Each key has a 1 in 128 chance of a
/// coordinate with a leading zero byte, and each signature the same for R/S.
const _keys = 150;
const _signaturesPerKey = 3;

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  const store = AndroidHolderKeyStore();
  const verifier = JoseEs256JwsVerifier();
  const prompt = SignPrompt(title: 'Integration test');

  tearDownAll(() async {
    await store.deleteKey(_authAlias);
    await store.deleteKey(_bulkAlias);
  });

  testWidgets('the wallet key is hardware-backed, per-use and attested', (
    _,
  ) async {
    final support = await store.support();
    expect(support.deviceSecure, isTrue, reason: 'set a screen lock');

    final nonce = b64Url(
      List.generate(32, (_) => Random.secure().nextInt(256)),
    );
    final details = await createWalletKey(
      store,
      alias: _authAlias,
      attestationChallenge: Uint8List.fromList(ascii.encode(nonce)),
    );
    expect(details.securityLevel.isHardware, isTrue);
    expect(details.authPerUse, isTrue);
    expect(details.invalidatedByNewBiometrics, isFalse);

    final jwk = await store.publicJwk(_authAlias);
    final chain = await store.attestationChain(_authAlias);
    expect(chain.length, greaterThanOrEqualTo(2));

    // Signing with this key shows the real prompt, so it is checked by hand
    // on the Key check screen rather than here.

    // For the backend cross-check (tool/check_attestation.py).
    // ignore: avoid_print
    print(
      'ATTESTATION_JSON ${jsonEncode({'nonce': nonce, 'jwk': jwk, 'security_level': details.securityLevel.name, 'chain': chain.map(base64.encode).toList()})}',
    );
  });

  testWidgets('bulk keys and signatures always encode to 32-byte values', (
    _,
  ) async {
    var shortCoordinates = 0;
    var shortSignatureHalves = 0;
    final header = b64Url(utf8.encode('{"alg":"ES256"}'));
    for (var k = 0; k < _keys; k++) {
      await store.createKey(_bulkAlias, requireUserAuth: false);
      final jwk = await store.publicJwk(_bulkAlias);
      expect(jwk['x'], hasLength(43));
      expect(jwk['y'], hasLength(43));
      expect(jwkThumbprint(jwk), hasLength(43));
      for (final c in ['x', 'y']) {
        if (base64Url.decode('${jwk[c]}=')[0] == 0) shortCoordinates++;
      }
      for (var s = 0; s < _signaturesPerKey; s++) {
        final input = Uint8List.fromList(
          ascii.encode('$header.${b64Url(utf8.encode('k$k s$s'))}'),
        );
        final signature = await store.sign(_bulkAlias, input, prompt: prompt);
        expect(signature, hasLength(64));
        if (signature[0] == 0) shortSignatureHalves++;
        if (signature[32] == 0) shortSignatureHalves++;
        expect(
          await verifier.verify(
            signingInput: input,
            signature: signature,
            algorithm: 'ES256',
            publicKeyJwk: jwk,
          ),
          isTrue,
          reason: 'key $k signature $s',
        );
      }
    }
    // ignore: avoid_print
    print(
      'BULK_RESULT keys=$_keys signatures=${_keys * _signaturesPerKey} '
      'leading_zero_coordinates=$shortCoordinates '
      'leading_zero_signature_halves=$shortSignatureHalves',
    );
  });
}
