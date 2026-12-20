import 'dart:convert';
import 'dart:io';

import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

final _vectors = Directory('test/vectors');
final _credentialJwt = _readVectorText('credential_sd_jwt.txt');
final _encodedDisclosures =
    (jsonDecode(_readVectorText('disclosures.json')) as List)
        .cast<Map<String, Object?>>();
final _codec = const SdJwtDisclosureCodec();
final _role =
    _codec.parseAndDigest(_encodedDisclosures[0]['encoded'] as String);
final _department =
    _codec.parseAndDigest(_encodedDisclosures[1]['encoded'] as String);

void main() {
  group('SdJwtDisclosureVerifier', () {
    const verifier = SdJwtDisclosureVerifier();
    test('accepts selected disclosures that match signed digests', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: _credentialJwt,
          disclosures: [_role],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [_role.digest, _department.digest],
        },
        requiredClaimNames: const {'role'},
      );

      expect(outcome.isValid, isTrue);
    });

    test('rejects a missing disclosure when its claim is required', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: _credentialJwt,
          disclosures: [_role],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [_role.digest, _department.digest],
        },
        requiredClaimNames: const {'role', 'department'},
      );

      expect(outcome.isValid, isFalse);
      expect(outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('rejects an extra disclosure absent from the signed digest list', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: _credentialJwt,
          disclosures: [_role, _department],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [_role.digest],
        },
      );

      expect(outcome.isValid, isFalse);
      expect(outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('allows an unrequested claim to remain undisclosed', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: _credentialJwt,
          disclosures: [_role],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [_role.digest, _department.digest],
        },
      );

      expect(outcome.isValid, isTrue);
    });
  });
}

String _readVectorText(String name) =>
    File('${_vectors.path}/$name').readAsStringSync().trim();
