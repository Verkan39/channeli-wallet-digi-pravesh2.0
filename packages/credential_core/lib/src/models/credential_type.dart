/// The claim grouping represented by a credential, as defined in the
/// credential and presentation format document.
///
/// This is package-side schema metadata. It does not add a `type` or `vct`
/// claim to the SD-JWT.
enum CredentialType {
  student,
  facultyStaff,
  residence,
}

/// The documented selectively disclosable claim names for a credential type.
extension CredentialTypeClaimNames on CredentialType {
  Set<String> get claimNames => switch (this) {
        CredentialType.student => _studentClaims,
        CredentialType.facultyStaff => _facultyStaffClaims,
        CredentialType.residence => _residenceClaims,
      };
}

const Set<String> _studentClaims = {
  'role',
  'degree',
  'branch',
  'department',
  'current_year',
  'enrolment_number',
  'photo_hash',
};

const Set<String> _facultyStaffClaims = {
  'role',
  'department',
  'designation',
  'photo_hash',
};

const Set<String> _residenceClaims = {
  'hostel_name',
  'room_number',
  'photo_hash',
};
