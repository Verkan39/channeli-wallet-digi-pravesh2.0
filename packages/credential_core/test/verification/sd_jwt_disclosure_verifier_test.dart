import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

final _credentialJwt =
    readVectorText('valid/credential_student.txt').split('~').first;
final _encodedDisclosures = readVectorJsonList('valid/disclosures_student.json')
    .cast<Map<String, Object?>>();
final _codec = const SdJwtDisclosureCodec();
final _role = _disclosureFor('role');
final _department = _disclosureFor('department');

EncodedDisclosure _disclosureFor(String claimName) => _codec.parseAndDigest(
      _encodedDisclosures.singleWhere(
        (item) => item['claim'] == claimName,
      )['encoded'] as String,
    );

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
