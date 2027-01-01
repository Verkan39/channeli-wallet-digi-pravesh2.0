import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

final _metadata = readVectorJson('metadata.json');
final _issuerKey = readVectorJson('keys/issuer_public_jwk.json');
final _deviceKey = readVectorJson('keys/device_public_jwk.json');
final _now = DateTime.parse(_metadata['verification_time'] as String);
final _credentials =
    (_metadata['credentials'] as List).cast<Map<String, Object?>>();

Future<IssuedCredentialVerificationResult> _verify(
  String compact, {
  Map<String, Object?>? holder,
  DateTime? at,
}) =>
    IssuedCredentialVerifier(clock: _FixedClock(at ?? _now)).verify(
      compactSdJwt: compact,
      trustedIssuerKeys: [_issuerKey],
      expectedIssuer: _metadata['issuer'] as String,
      holderPublicJwk: holder ?? _deviceKey,
    );

String _compact(String type) => readVectorText(
      _credentials.singleWhere((c) => c['credential_type'] == type)['file']
          as String,
    );

void main() {
  group('IssuedCredentialVerifier', () {
    for (final entry in _credentials) {
      final type = entry['credential_type'] as String;
      test('accepts the $type credential for this device and returns claims',
          () async {
        final result = await _verify(readVectorText(entry['file'] as String));

        expect(result.isValid, isTrue, reason: '${result.outcome.failure}');
        final received = result.credential!;
        expect(received.credentialType.name, type);
        expect(received.jti, entry['jti']);
        expect(
          received.claims.keys.toSet(),
          CredentialType.values.byName(type).claimNames,
        );
      });
    }

    test('rejects a credential bound to a different device key', () async {
      final otherKey = JsonWebKey.generate('ES256').toJson();
      final result = await _verify(
        _compact('student'),
        holder: {
          'kty': 'EC',
          'crv': 'P-256',
          'x': (otherKey['x'] as String).replaceAll('=', ''),
          'y': (otherKey['y'] as String).replaceAll('=', ''),
        },
      );

      expect(result.outcome.failure, VerificationFailure.holderKeyMismatch);
    });

    test('requires every signed disclosure to be present', () async {
      final parts = _compact('student').split('~');
      parts.removeAt(1); // drop one disclosure

      final result = await _verify(parts.join('~'));

      expect(result.outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('rejects a disclosure the issuer did not sign', () async {
      final residenceDisclosure = _compact('residence').split('~')[1];
      final parts = _compact('student').split('~');
      parts.insert(1, residenceDisclosure);

      final result = await _verify(parts.join('~'));

      expect(result.outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('rejects a repeated disclosure', () async {
      final parts = _compact('student').split('~');
      parts.insert(1, parts[1]);

      final result = await _verify(parts.join('~'));

      expect(result.outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('rejects an expired credential', () async {
      final result = await _verify(
        _compact('student'),
        at: _now.add(const Duration(days: 60)),
      );

      expect(result.outcome.failure, VerificationFailure.expired);
    });

    test('rejects a credential signed by someone else', () async {
      final forged = readVectorText('invalid/forged_credential.txt');
      final result = await _verify('${forged.split('~').first}~');

      expect(result.outcome.failure, VerificationFailure.invalidSignature);
    });

    test('rejects input that is not a bare SD-JWT', () async {
      final presentation = readVectorText(
        'valid/presentation_student_minimal.txt',
      );
      final result = await _verify(presentation);

      expect(result.outcome.failure, VerificationFailure.malformed);
    });
  });
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
