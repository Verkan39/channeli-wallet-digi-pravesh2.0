/// Fictional data for the W1 placeholder screens, matching the wireframes.
///
/// Shown only in the stage screen gallery's preview; signed-in screens use
/// the synced, verified credentials. Nothing here is real or sent anywhere.
library;

import 'package:credential_core/credential_core.dart';

class SampleCredential {
  const SampleCredential({
    required this.id,
    required this.kind,
    required this.title,
    required this.summary,
    required this.status,
    required this.fields,
  });

  final String id;

  /// Card label shown above the title, e.g. "Student".
  final String kind;
  final String title;
  final String summary;
  final CredentialDisplayStatus status;

  /// Label → value, in display order. Placeholders until Channel i OAuth
  /// settles the real field names.
  final List<(String, String)> fields;
}

const sampleHolderName = 'Aarav';

const sampleCredentials = [
  SampleCredential(
    id: 'student',
    kind: 'Student',
    title: 'Student ID',
    summary: 'B.Tech · Computer Science',
    status: CredentialDisplayStatus.valid,
    fields: [
      ('Role', 'Student'),
      ('Degree', 'B.Tech'),
      ('Branch', 'Computer Science'),
      ('Department', 'Computer Science and Engg.'),
      ('Year', '2'),
      ('Enrolment number', '24123001'),
      ('Photo', 'Your ID photo'),
    ],
  ),
  SampleCredential(
    id: 'residence',
    kind: 'Residence',
    title: 'Residence',
    summary: 'Rajendra Bhawan',
    status: CredentialDisplayStatus.expiringSoon,
    fields: [
      ('Hostel name', 'Rajendra Bhawan'),
      ('Room number', 'A-101'),
      ('Photo', 'Your ID photo'),
    ],
  ),
];

SampleCredential? sampleCredentialById(String id) {
  for (final c in sampleCredentials) {
    if (c.id == id) return c;
  }
  return null;
}

/// Verifier presets shown on "Who is asking?". Placeholders until the gate
/// rules are decided with Channel i OAuth.
class SamplePreset {
  const SamplePreset(this.name, this.fields, {this.needsResidence = false});
  final String name;
  final String fields;

  /// Hidden when the holder has no Residence credential.
  final bool needsResidence;
}

const samplePresets = [
  SamplePreset(
    'Hostel gate: I live here',
    'Hostel name, photo',
    needsResidence: true,
  ),
  SamplePreset('Hostel gate: visiting', 'Role, enrolment no., photo'),
  SamplePreset('Library', 'Role'),
  SamplePreset('Company', 'Role, degree, branch, enrolment no.'),
];

class SampleShare {
  const SampleShare(this.day, this.preset, this.card, this.fields, this.time);
  final String day;
  final String preset;
  final String card;
  final String fields;
  final String time;
}

const sampleHistory = [
  SampleShare(
    'Today',
    'Hostel gate: I live here',
    'Residence',
    'hostel name, photo',
    '09:41',
  ),
  SampleShare('Today', 'Library', 'Student ID', 'role', '08:15'),
  SampleShare(
    'Yesterday',
    'Company',
    'Student ID',
    'role, degree, branch, enrolment no.',
    '16:20',
  ),
  SampleShare(
    'Yesterday',
    'Custom share',
    'Student ID',
    'role, branch, enrolment no., photo',
    '11:02',
  ),
];
