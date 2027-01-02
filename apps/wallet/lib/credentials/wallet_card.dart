import 'package:credential_core/credential_core.dart';

import '../dev/sample_data.dart';
import 'credential_store.dart';

/// What a card and its details screen show, from a real credential or, in
/// the stage gallery, from sample data.
class WalletCard {
  const WalletCard({
    required this.id,
    required this.kind,
    required this.title,
    required this.summary,
    required this.status,
    required this.fields,
    this.shareable = true,
  });

  factory WalletCard.fromStored(StoredCredential c, DateTime now) {
    final claims = c.claims;
    String text(String name) => claims[name]?.toString() ?? '';
    final (kind, title, summary) = switch (c.type) {
      CredentialType.student => (
        'Student',
        'Student ID',
        _join([text('degree'), text('branch')]),
      ),
      CredentialType.residence => (
        'Residence',
        'Residence',
        text('hostel_name'),
      ),
      CredentialType.facultyStaff => switch (claims['role']) {
        'NonTeachingStaff' => (
          'Staff',
          'Staff ID',
          _join([text('designation'), text('department')]),
        ),
        _ => (
          'Faculty',
          'Faculty ID',
          _join([text('designation'), text('department')]),
        ),
      },
    };
    final status = c.status(now);
    return WalletCard(
      id: c.slot,
      kind: kind,
      title: title,
      summary: summary,
      status: status,
      fields: [
        for (final name in _claimOrder)
          if (claims.containsKey(name)) _field(name, claims[name]),
      ],
      shareable:
          c.held &&
          status != CredentialDisplayStatus.expired &&
          status != CredentialDisplayStatus.revoked,
    );
  }

  factory WalletCard.fromSample(SampleCredential s) => WalletCard(
    id: s.id,
    kind: s.kind,
    title: s.title,
    summary: s.summary,
    status: s.status,
    fields: s.fields,
  );

  /// The slot (`student`, `residence`, `facultyStaff:<role>`).
  final String id;

  /// Label above the title, such as "Student".
  final String kind;
  final String title;
  final String summary;
  final CredentialDisplayStatus status;

  /// Label and value, in display order.
  final List<(String, String)> fields;

  /// Can still be shown at a gate (W5): held, not expired, not revoked.
  final bool shareable;

  /// Expired and revoked cards stay visible, greyed.
  bool get inactive =>
      status == CredentialDisplayStatus.expired ||
      status == CredentialDisplayStatus.revoked;
}

const _claimOrder = [
  'role',
  'designation',
  'degree',
  'branch',
  'department',
  'current_year',
  'enrolment_number',
  'hostel_name',
  'room_number',
  'photo_hash',
];

(String, String) _field(String name, Object? value) => switch (name) {
  'role' => (
    'Role',
    switch (value) {
      'FacultyMember' => 'Faculty member',
      'NonTeachingStaff' => 'Non-teaching staff',
      _ => '$value',
    },
  ),
  'designation' => ('Designation', '$value'),
  'degree' => ('Degree', '$value'),
  'branch' => ('Branch', '$value'),
  'department' => ('Department', '$value'),
  'current_year' => ('Year', '$value'),
  'enrolment_number' => ('Enrolment number', '$value'),
  'hostel_name' => ('Hostel name', '$value'),
  'room_number' => ('Room number', '$value'),
  // The credential carries only a hash of the Channel i photo, which the
  // gate compares with its own copy; no image is kept on the phone.
  'photo_hash' => ('Photo', 'Your ID photo'),
  _ => (name, '$value'),
};

String _join(List<String> parts) =>
    parts.where((p) => p.isNotEmpty).join(' · ');
