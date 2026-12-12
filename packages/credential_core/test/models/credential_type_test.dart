import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('CredentialType claim groupings', () {
    test('exposes the documented claim names for each type', () {
      expect(CredentialType.student.claimNames, {
        'role',
        'degree',
        'branch',
        'department',
        'current_year',
        'enrolment_number',
        'photo_hash',
      });
      expect(CredentialType.facultyStaff.claimNames, {
        'role',
        'department',
        'designation',
        'photo_hash',
      });
      expect(CredentialType.residence.claimNames, {
        'hostel_name',
        'room_number',
        'photo_hash',
      });
    });

    test('parses a representative disclosure for every documented claim', () {
      for (final credentialType in CredentialType.values) {
        for (final claimName in credentialType.claimNames) {
          final parsed = Disclosure.fromJson({
            'salt': 'fixture-salt',
            'claim': claimName,
            'value': 'fixture-value',
          });
          expect(credentialType.claimNames, contains(parsed.claimName));
        }
      }
    });
  });
}
