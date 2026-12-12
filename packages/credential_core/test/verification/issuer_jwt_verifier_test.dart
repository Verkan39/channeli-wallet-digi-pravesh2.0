import 'dart:convert';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

const _keyId = 'issuer-key-1';

// RFC 7515 Appendix A.3 public/private P-256 test key. Never use for real data.
final _privateJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
  'kid': _keyId,
  'alg': 'ES256',
};

final _publicJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': _privateJwk['x'],
  'y': _privateJwk['y'],
  'kid': _keyId,
  'alg': 'ES256',
  'use': 'sig',
  'key_ops': ['verify'],
};

const _testIssuedAt = 1797120000;

String _signedJwt({Map<String, Object?> claimOverrides = const {}}) {
  final key = JsonWebKey.fromJson(Map<String, dynamic>.from(_privateJwk));
  final claims = <String, Object?>{
    'iss': 'channel-i',
    'jti': 'credential-123',
    'iat': _testIssuedAt,
    'exp': _testIssuedAt + 86400,
    'cnf': {
      'jwk': {
        'kty': 'EC',
        'crv': 'P-256',
        'x': _privateJwk['x'],
        'y': _privateJwk['y'],
      }
    },
    'status': {
      'status_list': {'uri': 'https://issuer.example/status', 'idx': 12}
    },
    '_sd_alg': 'sha-256',
    '_sd': <String>[],
    ...claimOverrides,
  };
  final builder = JsonWebSignatureBuilder()
    ..jsonContent = claims
    ..setProtectedHeader('kid', _keyId)
    ..addRecipient(key, algorithm: 'ES256');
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
      clock: _FixedClock(DateTime.utc(2026, 12, 13)),
    );

    test('returns claims only after a trusted ES256 signature verifies',
        () async {
      final result = await verifier.verify(
        compactJwt: _signedJwt(),
        trustedKeys: [_publicJwk],
        expectedIssuer: 'channel-i',
      );

      expect(result.isValid, isTrue);
      expect(result.verifiedJwt?.keyId, _keyId);
      expect(result.verifiedJwt?.claims['iss'], 'channel-i');
      expect(result.verifiedJwt?.envelope.jti, 'credential-123');
      expect(result.verifiedJwt?.envelope.issuedAt, DateTime.utc(2026, 12, 13));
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
