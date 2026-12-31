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

    test('accepts values that follow each documented value rule', () {
      final photoHash = 'A' * 43;
      expect(
        () {
          CredentialType.student.validateClaimValue('role', 'Student');
          CredentialType.student.validateClaimValue('current_year', 1);
          CredentialType.student.validateClaimValue('current_year', 6);
          CredentialType.student.validateClaimValue('enrolment_number', '0042');
          CredentialType.student.validateClaimValue('photo_hash', photoHash);
          CredentialType.facultyStaff
              .validateClaimValue('role', 'FacultyMember');
          CredentialType.facultyStaff.validateClaimValue(
            'role',
            'NonTeachingStaff',
          );
          CredentialType.residence.validateClaimValue('room_number', 'A-101');
        },
        returnsNormally,
      );
    });

    test('rejects roles that do not belong to the credential type', () {
      expect(
        () => CredentialType.student.validateClaimValue('role', 'Faculty'),
        throwsArgumentError,
      );
      expect(
        () => CredentialType.facultyStaff.validateClaimValue('role', 'Student'),
        throwsArgumentError,
      );
    });

    test('requires current_year to be an integer from 1 to 6', () {
      for (final value in <Object?>['3', 0, 7, 2.5, null]) {
        expect(
          () =>
              CredentialType.student.validateClaimValue('current_year', value),
          throwsArgumentError,
          reason: '$value',
        );
      }
    });

    test('requires photo_hash to be a Base64URL SHA-256 digest', () {
      for (final value in <Object?>[
        'A' * 42,
        'A' * 44,
        '${'A' * 42}+',
        '${'A' * 42}=',
        42,
      ]) {
        expect(
          () => CredentialType.student.validateClaimValue('photo_hash', value),
          throwsArgumentError,
          reason: '$value',
        );
      }
    });

    test('requires other claims to be non-empty strings', () {
      for (final value in <Object?>['', '   ', 42, null]) {
        expect(
          () =>
              CredentialType.residence.validateClaimValue('hostel_name', value),
          throwsArgumentError,
          reason: '$value',
        );
      }
    });

    test('rejects claims outside the credential type', () {
      expect(
        () => CredentialType.residence.validateClaimValue('role', 'Student'),
        throwsArgumentError,
      );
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
