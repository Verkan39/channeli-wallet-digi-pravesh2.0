import 'dart:convert';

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

/// The JSON value rules for each documented claim.
///
/// Issuers must produce, and the wallet expects, claim values of these types:
///
/// | Claim | Value |
/// |---|---|
/// | `role` | Channel i role name: `"Student"` in a Student credential; `"FacultyMember"` or `"NonTeachingStaff"` in a Faculty/Staff credential |
/// | `current_year` | integer from 1 to 6 |
/// | `photo_hash` | unpadded Base64URL SHA-256 digest (43 characters) |
/// | every other claim | non-empty string (`enrolment_number` and `room_number` stay strings to keep leading zeros and values like `A-101`) |
extension CredentialTypeClaimSchema on CredentialType {
  /// Role names allowed in this credential type's `role` claim.
  Set<String> get allowedRoles => switch (this) {
        CredentialType.student => const {'Student'},
        CredentialType.facultyStaff => const {
            'FacultyMember',
            'NonTeachingStaff',
          },
        CredentialType.residence => const {},
      };

  /// Throws [ArgumentError] unless [claimName] belongs to this credential type
  /// and [value] satisfies that claim's value rule.
  void validateClaimValue(String claimName, Object? value) {
    if (!claimNames.contains(claimName)) {
      throw ArgumentError.value(
        claimName,
        'claimName',
        'Not a documented claim for $name.',
      );
    }
    final isValid = switch (claimName) {
      'role' => value is String && allowedRoles.contains(value),
      'current_year' => value is int && value >= 1 && value <= 6,
      'photo_hash' => value is String && _isSha256Base64Url(value),
      _ => value is String && value.trim().isNotEmpty,
    };
    if (!isValid) {
      throw ArgumentError.value(
        value,
        claimName,
        'Does not satisfy the documented value rule for $name.$claimName.',
      );
    }
  }
}

/// Works out which credential type a set of claims belongs to, since the
/// format carries no separate type identifier: Residence credentials have
/// `hostel_name`; otherwise the `role` value tells Student from Faculty/Staff.
/// Returns null when the claims do not identify a type (for example a
/// presentation that reveals only `photo_hash`).
CredentialType? credentialTypeForClaims(Map<String, Object?> claims) {
  if (claims.containsKey('hostel_name') || claims.containsKey('room_number')) {
    return CredentialType.residence;
  }
  final role = claims['role'];
  for (final type in CredentialType.values) {
    if (type.allowedRoles.contains(role)) return type;
  }
  if (claims.keys.any(
    (name) => const {'degree', 'branch', 'current_year', 'enrolment_number'}
        .contains(name),
  )) {
    return CredentialType.student;
  }
  if (claims.containsKey('designation')) return CredentialType.facultyStaff;
  return null;
}

bool _isSha256Base64Url(String value) {
  if (value.length != 43 || !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    return false;
  }
  try {
    final bytes = base64Url.decode('$value=');
    return bytes.length == 32 && base64Url.encode(bytes) == '$value=';
  } on FormatException {
    return false;
  }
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
