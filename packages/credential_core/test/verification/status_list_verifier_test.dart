import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';
import '../support/keys.dart';

const _issuer = 'https://issuer.example';
const _statusListUri = 'https://issuer.example/status/1';
const _keyId = 'status-list-test-key';
final _now = DateTime.utc(2026, 12, 20, 12);

// A fresh key per test run keeps these tests independent of the shared
// vectors; the signatures are real ES256, verified by the default verifier.
final _signingKey = generateP256Key();
final _trustedKey = _publicJwk(_signingKey);

void main() {
  group('StatusListVerifier decompression cap', () {
    test('accepts a list within the cap', () async {
      final outcome = await _verifyBits(Uint8List(1024), maxBytes: 1024);
      expect(outcome.isValid, isTrue);
    });

    test('rejects a list that inflates beyond the cap as malformed', () async {
      // 4 MiB of zeros compresses to a few KB: a small "zip bomb".
      final outcome = await _verifyBits(Uint8List(4 * 1024 * 1024));
      expect(outcome.failure, VerificationFailure.malformed);
    });

    test('rejects data that is not zlib as malformed', () async {
      final outcome = await _verifyBits(null, rawList: 'bm90LXpsaWI');
      expect(outcome.failure, VerificationFailure.malformed);
    });

    test('the default cap is 16M one-bit slots', () {
      expect(
          StatusListVerifier.defaultMaxDecompressedBytes * 8, 16 * 1024 * 1024);
    });
  });

  group('StatusListVerifier token age', () {
    test('accepts a recently signed list without exp', () async {
      final outcome = await _verify(
        signedAt: _now.subtract(const Duration(minutes: 10)),
      );

      expect(outcome.isValid, isTrue);
    });

    test('rejects an old signed list even when it was fetched just now',
        () async {
      final outcome = await _verify(
        signedAt: _now.subtract(const Duration(days: 60)),
        retrievedAt: _now.subtract(const Duration(minutes: 1)),
      );

      expect(outcome.failure, VerificationFailure.staleStatusList);
    });

    test('accepts a list signed just inside the 24-hour limit', () async {
      final outcome = await _verify(
        signedAt: _now.subtract(const Duration(hours: 23, minutes: 59)),
      );

      expect(outcome.isValid, isTrue);
    });

    test('rejects a list signed just outside the 24-hour limit', () async {
      final outcome = await _verify(
        signedAt: _now.subtract(const Duration(hours: 24, minutes: 1)),
      );

      expect(outcome.failure, VerificationFailure.staleStatusList);
    });

    test('honours a configured maximum token age', () async {
      final outcome = await _verify(
        signedAt: _now.subtract(const Duration(hours: 2)),
        verifier: StatusListVerifier(
          clock: _FixedClock(_now),
          maxTokenAge: const Duration(hours: 1),
        ),
      );

      expect(outcome.failure, VerificationFailure.staleStatusList);
    });

    test('still rejects a list signed in the future beyond clock skew',
        () async {
      final outcome = await _verify(
        signedAt: _now.add(const Duration(minutes: 5)),
      );

      expect(outcome.failure, VerificationFailure.staleStatusList);
    });

    test('still rejects a list downloaded longer ago than maxOfflineAge',
        () async {
      final outcome = await _verify(
        signedAt: _now.subtract(const Duration(hours: 23)),
        retrievedAt: _now.subtract(const Duration(hours: 25)),
      );

      expect(outcome.failure, VerificationFailure.staleStatusList);
    });
  });
}

Future<VerificationOutcome> _verify({
  required DateTime signedAt,
  DateTime? retrievedAt,
  StatusListVerifier? verifier,
}) {
  final token = _signedStatusList(signedAt);
  return (verifier ?? StatusListVerifier(clock: _FixedClock(_now))).verify(
    compactStatusListJwt: token,
    retrievedAt: retrievedAt ?? _now.subtract(const Duration(minutes: 1)),
    trustedKeys: [_trustedKey],
    expectedIssuer: _issuer,
    expectedStatusListUri: _statusListUri,
    statusIndex: 0,
  );
}

String _signedStatusList(DateTime signedAt) {
  final builder = JsonWebSignatureBuilder()
    ..jsonContent = {
      'iss': _issuer,
      'sub': _statusListUri,
      'iat': signedAt.millisecondsSinceEpoch ~/ 1000,
      'ttl': 86400,
      'status_list': {
        'bits': 1,
        'lst': base64Url.encode(ZLibEncoder().convert([0])).replaceAll('=', ''),
      },
    }
    ..setProtectedHeader('typ', 'statuslist+jwt')
    ..setProtectedHeader('kid', _keyId)
    ..addRecipient(_signingKey, algorithm: 'ES256');
  return builder.build().toCompactSerialization();
}

Map<String, Object?> _publicJwk(JsonWebKey key) {
  final jwk = key.toJson();
  return {
    'kty': 'EC',
    'crv': 'P-256',
    'kid': _keyId,
    'x': (jwk['x'] as String).replaceAll('=', ''),
    'y': (jwk['y'] as String).replaceAll('=', ''),
  };
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}

Future<VerificationOutcome> _verifyBits(
  Uint8List? bits, {
  int maxBytes = StatusListVerifier.defaultMaxDecompressedBytes,
  String? rawList,
}) {
  final builder = JsonWebSignatureBuilder()
    ..jsonContent = {
      'iss': _issuer,
      'sub': _statusListUri,
      'iat': _now.subtract(const Duration(minutes: 5)).millisecondsSinceEpoch ~/
          1000,
      'ttl': 86400,
      'status_list': {
        'bits': 1,
        'lst': rawList ??
            base64Url.encode(ZLibEncoder().convert(bits!)).replaceAll('=', ''),
      },
    }
    ..setProtectedHeader('typ', 'statuslist+jwt')
    ..setProtectedHeader('kid', _keyId)
    ..addRecipient(_signingKey, algorithm: 'ES256');
  return StatusListVerifier(
    clock: _FixedClock(_now),
    maxDecompressedBytes: maxBytes,
  ).verify(
    compactStatusListJwt: builder.build().toCompactSerialization(),
    retrievedAt: _now.subtract(const Duration(minutes: 1)),
    trustedKeys: [_trustedKey],
    expectedIssuer: _issuer,
    expectedStatusListUri: _statusListUri,
    statusIndex: 0,
  );
}
