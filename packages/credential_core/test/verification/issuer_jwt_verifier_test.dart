import 'dart:convert';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

final _publicJwk = readVectorJson('keys/issuer_public_jwk.json');
final _issuerPrivateJwk = readVectorJson('keys/issuer_test_private_jwk.json');
final _devicePublicJwk = readVectorJson('keys/device_public_jwk.json');
final _devicePrivateJwk = readVectorJson('keys/device_test_private_jwk.json');
final _metadata = readVectorJson('metadata.json');
final _keyId = _publicJwk['kid'] as String;
final _testNow = DateTime.parse(_metadata['verification_time'] as String);
final _testIssuedAt = _testNow.millisecondsSinceEpoch ~/ 1000;

String _signedJwt({
  Map<String, Object?> claimOverrides = const {},
  Map<String, Object?> headerOverrides = const {},
  bool omitTyp = false,
  Map<String, Object?>? signingJwk,
}) {
  final key = JsonWebKey.fromJson({
    for (final entry in (signingJwk ?? _issuerPrivateJwk).entries)
      if (entry.key != 'kid') entry.key: entry.value,
  });
  final claims = <String, Object?>{
    'iss': 'channel-i',
    'jti': 'credential-123',
    'iat': _testIssuedAt,
    'exp': _testIssuedAt + 86400,
    'cnf': {'jwk': _devicePublicJwk},
    'status': {
      'status_list': {'uri': 'https://issuer.example/status', 'idx': 12}
    },
    '_sd_alg': 'sha-256',
    '_sd': <String>[],
    ...claimOverrides,
  };
  final header = <String, Object?>{
    'kid': _keyId,
    if (!omitTyp) 'typ': credentialJwtType,
    ...headerOverrides,
  };
  final builder = JsonWebSignatureBuilder()..jsonContent = claims;
  for (final entry in header.entries) {
    builder.setProtectedHeader(entry.key, entry.value);
  }
  builder.addRecipient(key, algorithm: 'ES256');
  return builder.build().toCompactSerialization();
}

class _FixedClock implements Clock {
  const _FixedClock(this.time);

  final DateTime time;

  @override
  DateTime now() => time;
}

void main() {
  group('IssuerJwtVerifier', () {
    final verifier = IssuerJwtVerifier(
      clock: _FixedClock(_testNow),
    );

    test('returns claims only after a trusted ES256 signature verifies',
        () async {
      final student = (_metadata['credentials'] as List)
          .cast<Map<String, Object?>>()
          .singleWhere((item) => item['credential_type'] == 'student');
      final result = await verifier.verify(
        compactJwt: readVectorText(student['file'] as String).split('~').first,
        trustedKeys: [_publicJwk],
        expectedIssuer: _metadata['issuer'] as String,
      );

      expect(result.isValid, isTrue);
      expect(result.verifiedJwt?.keyId, _keyId);
      expect(result.verifiedJwt?.protectedHeader['typ'], credentialJwtType);
      expect(result.verifiedJwt?.claims['iss'], _metadata['issuer']);
      expect(result.verifiedJwt?.envelope.jti, student['jti']);
      expect(result.verifiedJwt?.envelope.issuedAt,
          _testNow.subtract(const Duration(days: 1)));
      expect(
        jwkThumbprint(result.verifiedJwt!.envelope.holderKeyJwk),
        jwkThumbprint(_devicePublicJwk),
      );
    });

    test('rejects an issuer JWT without a typ header', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(omitTyp: true),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.malformed);
    });

    test('rejects other JWT types signed by the issuer key', () async {
      for (final typ in ['JWT', 'statuslist+jwt', 'kb+jwt', 'dc+sd-jwt']) {
        final result = await verifier.verify(
          compactJwt: _signedJwt(headerOverrides: {'typ': typ}),
          trustedKeys: [_publicJwk],
          expectedIssuer: 'channel-i',
        );

        expect(result.outcome.failure, VerificationFailure.malformed,
            reason: typ);
      }
    });

    test('rejects a credential signed by the device key under the issuer kid',
        () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(signingJwk: _devicePrivateJwk),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.invalidSignature);
    });

    test('rejects an issuer signature checked against the device key',
        () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(),
        trustedKeys: [
          {..._devicePublicJwk, 'kid': _keyId}
        ],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.invalidSignature);
    });

    test('rejects a JWT whose kid is not in the supplied trusted keys',
        () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(),
        trustedKeys: [
          <String, Object?>{..._publicJwk, 'kid': 'other-key'}
        ],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.unknownKey);
      expect(result.verifiedJwt, isNull);
    });

    test('rejects duplicate matching keys as ambiguous', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(),
        trustedKeys: [_publicJwk, _publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.malformed);
    });

    test('rejects algorithms other than ES256', () async {
      final parts = _signedJwt().split('.');
      final header = <String, Object?>{
        'alg': 'ES384',
        'kid': _keyId,
        'typ': credentialJwtType,
      };
      final changedHeader =
          base64Url.encode(utf8.encode(jsonEncode(header))).replaceAll('=', '');
      final result = await verifier.verify(
        compactJwt: '$changedHeader.${parts[1]}.${parts[2]}',
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.unsupportedAlgorithm);
    });

    test('rejects a modified signature', () async {
      final jwt = _signedJwt();
      final parts = jwt.split('.');
      final signature = parts[2];
      final changedFirstChar = signature[0] == 'A' ? 'B' : 'A';
      final changedSignature = '$changedFirstChar${signature.substring(1)}';

      final result = await verifier.verify(
        compactJwt: '${parts[0]}.${parts[1]}.$changedSignature',
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.invalidSignature);
    });

    test('rejects a modified payload with the original signature', () async {
      final parts = _signedJwt().split('.');
      final claims = jsonDecode(
        utf8.decode(base64Url.decode(
          parts[1].padRight((parts[1].length + 3) ~/ 4 * 4, '='),
        )),
      ) as Map<String, dynamic>;
      claims['jti'] = 'tampered-credential';
      final alteredPayload =
          base64Url.encode(utf8.encode(jsonEncode(claims))).replaceAll('=', '');

      final result = await verifier.verify(
        compactJwt: '${parts[0]}.$alteredPayload.${parts[2]}',
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.invalidSignature);
    });

    test('rejects compact strings that are not three-part JWTs', () async {
      final result = await verifier.verify(
        compactJwt: 'not.a.jwt.with.extra.parts',
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.malformed);
    });

    test('rejects a valid signature from an unexpected issuer', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'different-issuer',
      );

      expect(result.outcome.failure, VerificationFailure.unknownIssuer);
    });

    test('rejects missing required envelope fields', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(claimOverrides: {'status': null}),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.malformed);
    });

    test('rejects unsupported disclosure digest algorithms', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(claimOverrides: {'_sd_alg': 'sha-512'}),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.unsupportedAlgorithm);
    });

    test('rejects a credential that has expired', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(claimOverrides: {
          'iat': _testIssuedAt - 86400,
          'exp': _testIssuedAt,
        }),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.expired);
    });

    test('allows a credential issued within 30 seconds in the future',
        () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(claimOverrides: {
          'iat': _testIssuedAt + 20,
          'exp': _testIssuedAt + 86400,
        }),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.isValid, isTrue);
    });

    test('can leave the validity period to the caller', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(claimOverrides: {
          'iat': _testIssuedAt - 86400,
          'exp': _testIssuedAt,
        }),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
        checkValidityPeriod: false,
      );

      expect(result.isValid, isTrue);
    });

    test('rejects a credential issued in the future', () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(claimOverrides: {
          'iat': _testIssuedAt + 86400,
          'exp': _testIssuedAt + 172800,
        }),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.outcome.failure, VerificationFailure.notYetValid);
    });
  });
}
