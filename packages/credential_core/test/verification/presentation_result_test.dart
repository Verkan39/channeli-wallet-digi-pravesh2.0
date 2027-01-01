import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

final _metadata = readVectorJson('metadata.json');
final _issuerKey = readVectorJson('keys/issuer_public_jwk.json');
final _now = DateTime.parse(_metadata['verification_time'] as String);

Future<PresentationVerificationResult> _verify(String file) =>
    PresentationVerifier(clock: _FixedClock(_now)).verifyPresentation(
      compactPresentation: readVectorText(file),
      trustedIssuerKeys: [_issuerKey],
      expectedIssuer: _metadata['issuer'] as String,
      expectedAudience: _metadata['audience'] as String,
      compactStatusListJwt: readVectorText('valid/status_list.txt'),
      statusListRetrievedAt:
          DateTime.parse(_metadata['status_list_retrieved_at'] as String),
    );

void main() {
  group('verifyPresentation', () {
    test('returns only the disclosed, verified claims and the metadata',
        () async {
      final result = await _verify('valid/presentation_residence_gate.txt');

      expect(result.isValid, isTrue);
      expect(result.claims.keys.toSet(), {'hostel_name', 'photo_hash'});
      expect(result.claims['hostel_name'], 'Rajendra Bhawan');
      expect(result.credentialType, CredentialType.residence);
      expect(result.envelope!.jti, 'ciw-vector-residence-001');
      expect(result.envelope!.statusListIndex, 3);
    });

    test('identifies a Student credential from a role-only presentation',
        () async {
      final result = await _verify('valid/presentation_student_minimal.txt');
      expect(result.claims, {'role': 'Student'});
      expect(result.credentialType, CredentialType.student);
    });

    test('returns no claims for a rejected presentation', () async {
      final result = await _verify('invalid/revoked_credential.txt');
      expect(result.failure, VerificationFailure.revoked);
      expect(result.claims, isEmpty);
      expect(result.envelope, isNull);
    });

    test('verify() still returns the same outcome', () async {
      final outcome =
          await PresentationVerifier(clock: _FixedClock(_now)).verify(
        compactPresentation:
            readVectorText('valid/presentation_student_full.txt'),
        trustedIssuerKeys: [_issuerKey],
        expectedIssuer: _metadata['issuer'] as String,
        expectedAudience: _metadata['audience'] as String,
        compactStatusListJwt: readVectorText('valid/status_list.txt'),
        statusListRetrievedAt:
            DateTime.parse(_metadata['status_list_retrieved_at'] as String),
      );
      expect(outcome.isValid, isTrue);
    });
  });

  group('credentialTypeForClaims', () {
    test('uses hostel or room for Residence and role otherwise', () {
      expect(credentialTypeForClaims({'room_number': 'A-1'}),
          CredentialType.residence);
      expect(credentialTypeForClaims({'role': 'NonTeachingStaff'}),
          CredentialType.facultyStaff);
      expect(
          credentialTypeForClaims({'branch': 'CSE'}), CredentialType.student);
      expect(credentialTypeForClaims({'designation': 'Professor'}),
          CredentialType.facultyStaff);
    });

    test('returns null when the claims do not identify the type', () {
      expect(credentialTypeForClaims({'photo_hash': 'x' * 43}), isNull);
      expect(credentialTypeForClaims({'department': 'CSE'}), isNull);
    });
  });
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
