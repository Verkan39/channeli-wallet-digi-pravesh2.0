import 'dart:typed_data';

import 'dart:convert';

import 'package:channeli_wallet/keys/holder_key.dart';
import 'package:credential_core/credential_core.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_android.dart';
import 'support/p256.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late FakeAndroid android;
  const store = AndroidHolderKeyStore();

  setUp(() => android = FakeAndroid());

  test('an enrolment proof signed through the channel verifies', () async {
    final signer = await DeviceHolderKeySigner.open(store);
    final proof = await EnrolmentProofBuilder(signer: signer)
        .build(audience: 'http://localhost:8000', nonce: 'n-123');

    final parts = proof.split('.');
    final header = jsonDecode(utf8.decode(decodeB64Url(parts[0]))) as Map;
    expect(header['jwk'], signer.publicKeyJwk);
    expect(
      await const JoseEs256JwsVerifier().verify(
        signingInput: Uint8List.fromList(
          ascii.encode('${parts[0]}.${parts[1]}'),
        ),
        signature: decodeB64Url(parts[2]),
        algorithm: 'ES256',
        publicKeyJwk: signer.publicKeyJwk,
      ),
      isTrue,
    );
    final sign = android.calls.singleWhere((c) => c.method == 'sign');
    expect((sign.arguments as Map)['title'], 'Confirm it’s you');
    expect((sign.arguments as Map)['alias'], walletKeyAlias);
  });

  test('Android error codes become specific errors', () async {
    const expected = {
      'cancelled': HolderKeyError.cancelled,
      'locked_out': HolderKeyError.lockedOut,
      'no_screen_lock': HolderKeyError.noScreenLock,
      'key_invalidated': HolderKeyError.keyInvalidated,
      'key_missing': HolderKeyError.keyMissing,
      'auth_unavailable': HolderKeyError.authUnavailable,
      'key_generation_failed': HolderKeyError.keyGenerationFailed,
      'something_new': HolderKeyError.failed,
    };
    for (final MapEntry(key: code, value: error) in expected.entries) {
      android.failWith = code;
      await expectLater(
        store.sign('a', Uint8List(1), prompt: const SignPrompt(title: 't')),
        throwsA(
          isA<HolderKeyException>().having((e) => e.error, 'error', error),
        ),
      );
    }
  });

  test('an unexpected public key is rejected, not passed on', () async {
    android.spkiOverride = Uint8List.fromList(android.key.spki..[90] ^= 1);
    await expectLater(
      store.publicJwk(walletKeyAlias),
      throwsA(
        isA<HolderKeyException>().having(
          (e) => e.error,
          'error',
          HolderKeyError.badKeyData,
        ),
      ),
    );
  });

  group('createWalletKey', () {
    final challenge = Uint8List.fromList(ascii.encode('nonce'));

    test('passes the challenge and requires per-use auth', () async {
      final details = await createWalletKey(
        store,
        attestationChallenge: challenge,
      );
      expect(details.authPerUse, isTrue);
      final create = android.calls.singleWhere((c) => c.method == 'createKey');
      expect((create.arguments as Map)['challenge'], challenge);
      expect((create.arguments as Map)['requireAuth'], isTrue);
    });

    test('refuses a phone without a screen lock', () async {
      android.deviceSecure = false;
      await expectLater(
        createWalletKey(store, attestationChallenge: challenge),
        throwsA(
          isA<HolderKeyException>().having(
            (e) => e.error,
            'error',
            HolderKeyError.noScreenLock,
          ),
        ),
      );
      expect(android.calls.any((c) => c.method == 'createKey'), isFalse);
    });

    for (final (name, change) in [
      ('software-only key', {'securityLevel': 'software'}),
      ('key with an unlock window', {'authTimeoutSeconds': 30}),
    ]) {
      test('deletes and refuses a $name', () async {
        android.details = {...android.details, ...change};
        await expectLater(
          createWalletKey(store, attestationChallenge: challenge),
          throwsA(
            isA<HolderKeyException>().having(
              (e) => e.error,
              'error',
              HolderKeyError.notHardwareBacked,
            ),
          ),
        );
        expect(android.calls.last.method, 'deleteKey');
      });
    }
  });
}
