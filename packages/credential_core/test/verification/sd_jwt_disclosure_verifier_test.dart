import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('SdJwtDisclosureVerifier', () {
    const verifier = SdJwtDisclosureVerifier();
    const codec = SdJwtDisclosureCodec();

    final role = codec.encode(
      const Disclosure(
          salt: 'salt-role', claimName: 'role', claimValue: 'Student'),
    );
    final branch = codec.encode(
      const Disclosure(
          salt: 'salt-branch', claimName: 'branch', claimValue: 'CSE'),
    );

    test('accepts selected disclosures that match signed digests', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: 'issuer.jwt.signature',
          disclosures: [role],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [role.digest, branch.digest],
        },
        requiredClaimNames: const {'role'},
      );

      expect(outcome.isValid, isTrue);
    });

    test('rejects a missing disclosure when its claim is required', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: 'issuer.jwt.signature',
          disclosures: [role],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [role.digest, branch.digest],
        },
        requiredClaimNames: const {'role', 'branch'},
      );

      expect(outcome.isValid, isFalse);
      expect(outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('rejects an extra disclosure absent from the signed digest list', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: 'issuer.jwt.signature',
          disclosures: [role, branch],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [role.digest],
        },
      );

      expect(outcome.isValid, isFalse);
      expect(outcome.failure, VerificationFailure.disclosureMismatch);
    });

    test('allows an unrequested claim to remain undisclosed', () {
      final outcome = verifier.verify(
        sdJwt: SdJwt(
          issuerSignedJwt: 'issuer.jwt.signature',
          disclosures: [role],
        ),
        verifiedIssuerClaims: {
          '_sd_alg': 'sha-256',
          '_sd': [role.digest, branch.digest],
        },
      );

      expect(outcome.isValid, isTrue);
    });
  });
}
