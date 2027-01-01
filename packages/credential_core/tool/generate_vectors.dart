// Regenerates the shared test vectors in <repo>/test-vectors.
//
// Run from packages/credential_core:
//
//     dart run tool/generate_vectors.dart                  # everything
//     dart run tool/generate_vectors.dart --only enrolment # one set
//
// Sets: `reference` (credentials, presentations, Status Lists) and
// `enrolment` (device enrolment proofs). Regenerating a set re-signs it.
// Keys are read from test-vectors/keys and never generated here. Every
// payload is deterministic (fixed salts, times, and IDs); only the ECDSA
// signatures change between runs, because ES256 signing is randomised. Run it
// only when the format changes, then rerun `dart test`.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:crypto/crypto.dart';
import 'package:jose/jose.dart';

final _root =
    Directory.fromUri(Platform.script.resolve('../../../test-vectors/'));

const _issuer = 'https://issuer.example';
const _audience = 'digipravesh://verifier';
const _statusListUri = 'https://issuer.example/status/1';
const _statusListTtlSeconds = 86400;
const _credentialLifetime = Duration(days: 30);

// Fixed clock shared by every vector and by the tests that read them.
final _now = DateTime.utc(2026, 12, 20, 12);
final _credentialIssuedAt = _now.subtract(const Duration(days: 1));
final _statusListSignedAt = _now.subtract(const Duration(minutes: 10));
final _statusListRetrievedAt = _now.subtract(const Duration(minutes: 1));

// Bit positions in the published Status List.
const _studentIndex = 0;
const _revokedStudentIndex = 1;
const _facultyIndex = 2;
const _residenceIndex = 3;
const _expiredStudentIndex = 4;

// Placeholder photo bytes. A real issuer hashes the original image bytes.
final _studentPhotoHash = _b64(
  sha256.convert(utf8.encode('ciw-test-vector-photo:student')).bytes,
);
final _facultyPhotoHash = _b64(
  sha256.convert(utf8.encode('ciw-test-vector-photo:faculty')).bytes,
);

final _studentClaims = <String, Object?>{
  'role': 'Student',
  'degree': 'B.Tech',
  'branch': 'Computer Science and Engineering',
  'department': 'Computer Science and Engineering',
  'current_year': 3,
  'enrolment_number': '23114001',
  'photo_hash': _studentPhotoHash,
};
final _facultyClaims = <String, Object?>{
  'role': 'FacultyMember',
  'department': 'Computer Science and Engineering',
  'designation': 'Assistant Professor',
  'photo_hash': _facultyPhotoHash,
};
final _residenceClaims = <String, Object?>{
  'hostel_name': 'Rajendra Bhawan',
  'room_number': 'A-101',
  'photo_hash': _studentPhotoHash,
};

Future<void> main(List<String> args) async {
  const sets = {'reference', 'enrolment'};
  String? only;
  final index = args.indexOf('--only');
  if (index != -1) {
    only = index + 1 < args.length ? args[index + 1] : null;
    if (!sets.contains(only)) {
      stderr.writeln('Usage: generate_vectors.dart [--only ${sets.join('|')}]');
      exitCode = 64;
      return;
    }
  }
  if (only == null || only == 'reference') await _reference();
  if (only == null || only == 'enrolment') await _enrolment();
}

Future<void> _reference() async {
  final issuerPublic = _readJson('keys/issuer_public_jwk.json');
  final issuerKey = _signingKey(_readJson('keys/issuer_test_private_jwk.json'));
  final devicePublic = _readJson('keys/device_public_jwk.json');
  final deviceKey = _signingKey(_readJson('keys/device_test_private_jwk.json'));
  final issuerKid = issuerPublic['kid'] as String;
  if (issuerKid != jwkThumbprint(issuerPublic)) {
    throw StateError('Issuer kid must equal its RFC 7638 thumbprint.');
  }
  if (jwkThumbprint(devicePublic) == issuerKid) {
    throw StateError('Issuer and device test keys must be different keys.');
  }

  final issuer = _Issuer(issuerKey, issuerKid, devicePublic);
  final holder = _JoseHolderSigner(deviceKey, devicePublic);

  // Valid credentials.
  final student = issuer.issue(
    type: CredentialType.student,
    jti: 'ciw-vector-student-001',
    claims: _studentClaims,
    statusIndex: _studentIndex,
  );
  final faculty = issuer.issue(
    type: CredentialType.facultyStaff,
    jti: 'ciw-vector-faculty-001',
    claims: _facultyClaims,
    statusIndex: _facultyIndex,
  );
  final residence = issuer.issue(
    type: CredentialType.residence,
    jti: 'ciw-vector-residence-001',
    claims: _residenceClaims,
    statusIndex: _residenceIndex,
  );

  // Valid presentations.
  final validPresentations = <_PresentationVector>[
    _PresentationVector(
      file: 'valid/presentation_student_minimal.txt',
      credential: student,
      claims: const {'role'},
      text: await _present(student, const {'role'}, holder, _now),
    ),
    _PresentationVector(
      file: 'valid/presentation_student_full.txt',
      credential: student,
      claims: _studentClaims.keys.toSet(),
      text: await _present(student, _studentClaims.keys.toSet(), holder, _now),
    ),
    _PresentationVector(
      file: 'valid/presentation_faculty_staff.txt',
      credential: faculty,
      claims: const {'role', 'department', 'designation'},
      text: await _present(
        faculty,
        const {'role', 'department', 'designation'},
        holder,
        _now,
      ),
    ),
    _PresentationVector(
      file: 'valid/presentation_residence_gate.txt',
      credential: residence,
      claims: const {'hostel_name', 'photo_hash'},
      text: await _present(
        residence,
        const {'hostel_name', 'photo_hash'},
        holder,
        _now,
      ),
    ),
  ];

  final statusList = _statusList(
    key: issuerKey,
    kid: issuerKid,
    signedAt: _statusListSignedAt,
    revokedIndexes: const {_revokedStudentIndex},
  );

  // Invalid cases, each mapped to the failure a verifier must report.
  final minimal = validPresentations.first.text;
  final invalidCases = <_InvalidCase>[
    _InvalidCase(
      name: 'tampered_disclosure',
      description: 'The revealed role disclosure was edited after issuance.',
      expectedFailure: VerificationFailure.disclosureMismatch,
      presentation: _tamperRole(minimal),
    ),
    _InvalidCase(
      name: 'replayed_proof',
      description: 'A QR captured and scanned two minutes later.',
      expectedFailure: VerificationFailure.staleProof,
      presentation: await _present(
        student,
        const {'role'},
        holder,
        _now.subtract(const Duration(minutes: 2)),
      ),
    ),
    _InvalidCase(
      name: 'wrong_holder_key',
      description:
          'Credential copied to another phone: the Key Binding JWT is signed '
          'by a key other than the credential cnf.jwk.',
      expectedFailure: VerificationFailure.invalidKeyBindingProof,
      presentation: await _present(
        student,
        const {'role'},
        _JoseHolderSigner(issuerKey, issuerPublic),
        _now,
      ),
    ),
    _InvalidCase(
      name: 'expired_credential',
      description: 'A Student credential whose exp has passed.',
      expectedFailure: VerificationFailure.expired,
      presentation: await _present(
        issuer.issue(
          type: CredentialType.student,
          jti: 'ciw-vector-student-expired',
          claims: _studentClaims,
          statusIndex: _expiredStudentIndex,
          issuedAt: _now.subtract(const Duration(days: 31)),
        ),
        const {'role'},
        holder,
        _now,
      ),
    ),
    _InvalidCase(
      name: 'revoked_credential',
      description: 'A Student credential whose Status List bit is set.',
      expectedFailure: VerificationFailure.revoked,
      presentation: await _present(
        issuer.issue(
          type: CredentialType.student,
          jti: 'ciw-vector-student-revoked',
          claims: _studentClaims,
          statusIndex: _revokedStudentIndex,
        ),
        const {'role'},
        holder,
        _now,
      ),
    ),
    _InvalidCase(
      name: 'forged_credential',
      description:
          'A credential claiming the issuer kid but signed by a different key.',
      expectedFailure: VerificationFailure.invalidSignature,
      presentation: await _present(
        _Issuer(deviceKey, issuerKid, devicePublic).issue(
          type: CredentialType.student,
          jti: 'ciw-vector-student-forged',
          claims: _studentClaims,
          statusIndex: _studentIndex,
        ),
        const {'role'},
        holder,
        _now,
      ),
    ),
    _InvalidCase(
      name: 'wrong_typ',
      description: 'An issuer-signed JWT whose typ is not ciw+sd-jwt.',
      expectedFailure: VerificationFailure.malformed,
      presentation: await _present(
        issuer.issue(
          type: CredentialType.student,
          jti: 'ciw-vector-student-wrong-typ',
          claims: _studentClaims,
          statusIndex: _studentIndex,
          typ: 'JWT',
        ),
        const {'role'},
        holder,
        _now,
      ),
    ),
    _InvalidCase(
      name: 'stale_status_list',
      description:
          'A valid presentation checked against a Status List the issuer '
          'signed 25 hours ago, although it was downloaded recently.',
      expectedFailure: VerificationFailure.staleStatusList,
      presentation: minimal,
      statusListFile: 'invalid/status_list_signed_25h_ago.txt',
      statusList: _statusList(
        key: issuerKey,
        kid: issuerKid,
        signedAt: _now.subtract(const Duration(hours: 25)),
        revokedIndexes: const {_revokedStudentIndex},
      ),
    ),
  ];

  // Write everything.
  _write('valid/credential_student.txt', student.compact);
  _write('valid/credential_faculty_staff.txt', faculty.compact);
  _write('valid/credential_residence.txt', residence.compact);
  _write(
    'valid/disclosures_student.json',
    _prettyJson([
      for (final d in student.disclosures)
        {
          'claim': d.disclosure.claimName,
          'value': d.disclosure.claimValue,
          'salt': d.disclosure.salt,
          'encoded': d.encoded,
          'digest': d.digest,
        },
    ]),
  );
  for (final p in validPresentations) {
    _write(p.file, p.text);
  }
  _write('valid/status_list.txt', statusList);
  for (final c in invalidCases) {
    _write(c.file, c.presentation);
    if (c.statusListFile != null) _write(c.statusListFile!, c.statusList!);
  }
  _write(
    'invalid/manifest.json',
    _prettyJson({
      'cases': [
        for (final c in invalidCases)
          {
            'name': c.name,
            'description': c.description,
            'presentation': c.file,
            'status_list': c.statusListFile ?? 'valid/status_list.txt',
            'expected_failure': c.expectedFailure.name,
          },
      ],
    }),
  );
  _write(
    'metadata.json',
    _prettyJson({
      'issuer': _issuer,
      'audience': _audience,
      'issuer_kid': issuerKid,
      'credential_jwt_typ': credentialJwtType,
      'status_list_uri': _statusListUri,
      'verification_time': _iso(_now),
      'status_list_retrieved_at': _iso(_statusListRetrievedAt),
      'credentials': [
        for (final c in [student, faculty, residence])
          {
            'file': 'valid/credential_${_fileStem(c.type)}.txt',
            'credential_type': c.type.name,
            'jti': c.jti,
            'status_list_index': c.statusIndex,
            'issued_at': _iso(c.issuedAt),
            'expires_at': _iso(c.issuedAt.add(_credentialLifetime)),
          },
      ],
      'valid_presentations': [
        for (final p in validPresentations)
          {
            'file': p.file,
            'credential_type': p.credential.type.name,
            'disclosed_claims': p.claims.toList(),
            'utf8_bytes': utf8.encode(p.text).length,
          },
      ],
    }),
  );
  _write('README.md', _readme(validPresentations, invalidCases));

  stdout.writeln('Wrote test vectors to ${_root.path}');
  for (final p in validPresentations) {
    stdout.writeln('  ${p.file}: ${utf8.encode(p.text).length} bytes');
  }
}

// Device enrolment proofs --------------------------------------------------

/// The server challenge used by every enrolment vector.
final _enrolmentNonce = _b64(
  sha256.convert(utf8.encode('ciw-test-vector-enrolment-nonce')).bytes,
);
const _enrolmentIatSkewSeconds = 300;

Future<void> _enrolment() async {
  final issuerKey = _signingKey(_readJson('keys/issuer_test_private_jwk.json'));
  final devicePublic = _readJson('keys/device_public_jwk.json');
  final devicePrivate = _readJson('keys/device_test_private_jwk.json');
  final deviceKey = _signingKey(devicePrivate);
  final holder = _JoseHolderSigner(deviceKey, devicePublic);

  final valid = await EnrolmentProofBuilder(
    signer: holder,
    clock: _FixedClock(_now),
  ).build(audience: _issuer, nonce: _enrolmentNonce);

  String signed({
    Map<String, Object?> header = const {},
    Map<String, Object?> payload = const {},
    Set<String> dropClaims = const {},
    JsonWebKey? key,
  }) {
    final claims = <String, Object?>{
      'aud': _issuer,
      'nonce': _enrolmentNonce,
      'iat': _seconds(_now),
      ...payload,
    }..removeWhere((name, _) => dropClaims.contains(name));
    return _signJws(
      key ?? deviceKey,
      {
        'typ': enrolmentProofJwtType,
        'alg': 'ES256',
        'jwk': {
          'kty': 'EC',
          'crv': 'P-256',
          'x': devicePublic['x'],
          'y': devicePublic['y'],
        },
        ...header,
      },
      claims,
    );
  }

  String withHeader(String jws, Map<String, Object?> header) {
    final parts = jws.split('.');
    return '${_b64(utf8.encode(jsonEncode(header)))}.${parts[1]}.${parts[2]}';
  }

  String alterSignature(String jws) {
    final parts = jws.split('.');
    final s = parts[2];
    return '${parts[0]}.${parts[1]}.${s[0] == 'A' ? 'B' : 'A'}${s.substring(1)}';
  }

  final validHeader = jsonDecode(
    utf8.decode(base64Url.decode(base64Url.normalize(valid.split('.')[0]))),
  ) as Map<String, Object?>;

  final cases = <Map<String, Object?>>[
    {
      'name': 'wrong_audience',
      'description': 'Proof addressed to a different issuer.',
      'expected_error': 'wrong_audience',
      'proof': signed(payload: {'aud': 'https://other-issuer.example'}),
    },
    {
      'name': 'wrong_nonce',
      'description': 'Proof for a different server challenge.',
      'expected_error': 'wrong_nonce',
      'proof': signed(payload: {
        'nonce': _b64(sha256.convert(utf8.encode('another-nonce')).bytes),
      }),
    },
    {
      'name': 'stale_proof',
      'description': 'Proof made 10 minutes before verification.',
      'expected_error': 'stale_proof',
      'proof': signed(payload: {
        'iat': _seconds(_now.subtract(const Duration(minutes: 10))),
      }),
    },
    {
      'name': 'future_proof',
      'description': 'Proof dated 10 minutes after verification.',
      'expected_error': 'stale_proof',
      'proof': signed(payload: {
        'iat': _seconds(_now.add(const Duration(minutes: 10))),
      }),
    },
    {
      'name': 'wrong_type',
      'description': 'A JWT whose typ is not enrol+jwt.',
      'expected_error': 'wrong_type',
      'proof': signed(header: {'typ': 'JWT'}),
    },
    {
      'name': 'unsupported_algorithm',
      'description': 'Header claims an algorithm other than ES256.',
      'expected_error': 'unsupported_algorithm',
      'proof': withHeader(valid, {...validHeader, 'alg': 'HS256'}),
    },
    {
      'name': 'private_key_in_header',
      'description': 'The header jwk includes private key material (d).',
      'expected_error': 'invalid_key',
      'proof': signed(header: {
        'jwk': {
          'kty': 'EC',
          'crv': 'P-256',
          'x': devicePrivate['x'],
          'y': devicePrivate['y'],
          'd': devicePrivate['d'],
        },
      }),
    },
    {
      'name': 'key_mismatch',
      'description': 'Header carries the device key, but another key signed.',
      'expected_error': 'bad_signature',
      'proof': signed(key: issuerKey),
    },
    {
      'name': 'bad_signature',
      'description': 'A valid proof with one signature character changed.',
      'expected_error': 'bad_signature',
      'proof': alterSignature(valid),
    },
    {
      'name': 'missing_nonce',
      'description': 'Payload without the nonce claim.',
      'expected_error': 'malformed',
      'proof': signed(dropClaims: {'nonce'}),
    },
  ];

  _write('enrolment/valid_proof.txt', valid);
  for (final c in cases) {
    _write('enrolment/${c['name']}.txt', c['proof'] as String);
  }
  _write(
    'enrolment/manifest.json',
    _prettyJson({
      'audience': _issuer,
      'nonce': _enrolmentNonce,
      'verification_time': _iso(_now),
      'iat_skew_seconds': _enrolmentIatSkewSeconds,
      'device_public_jwk': 'keys/device_public_jwk.json',
      'valid': 'enrolment/valid_proof.txt',
      'invalid': [
        for (final c in cases)
          {
            'name': c['name'],
            'description': c['description'],
            'file': 'enrolment/${c['name']}.txt',
            'expected_error': c['expected_error'],
          },
      ],
    }),
  );
  stdout.writeln('Wrote enrolment vectors to ${_root.path}enrolment/');
}

class _IssuedCredential {
  _IssuedCredential({
    required this.type,
    required this.jti,
    required this.statusIndex,
    required this.issuedAt,
    required this.issuerSignedJwt,
    required this.disclosures,
  });

  final CredentialType type;
  final String jti;
  final int statusIndex;
  final DateTime issuedAt;
  final String issuerSignedJwt;
  final List<EncodedDisclosure> disclosures;

  /// What the wallet receives: `<issuer-signed-JWT>~<d1>~...~<dN>~`.
  String get compact => SdJwt(
        issuerSignedJwt: issuerSignedJwt,
        disclosures: disclosures,
      ).toCompactSerialization();
}

class _Issuer {
  _Issuer(this._key, this._kid, this._holderPublicJwk);

  final JsonWebKey _key;
  final String _kid;
  final Map<String, Object?> _holderPublicJwk;

  _IssuedCredential issue({
    required CredentialType type,
    required String jti,
    required Map<String, Object?> claims,
    required int statusIndex,
    DateTime? issuedAt,
    String typ = credentialJwtType,
  }) {
    const codec = SdJwtDisclosureCodec();
    final disclosures = [
      for (final entry in claims.entries)
        () {
          type.validateClaimValue(entry.key, entry.value);
          return codec.encode(
            Disclosure(
              salt: _salt(type, entry.key),
              claimName: entry.key,
              claimValue: entry.value,
            ),
          );
        }(),
    ];
    final iat = issuedAt ?? _credentialIssuedAt;
    final envelope = CredentialEnvelope(
      issuer: _issuer,
      jti: jti,
      issuedAt: iat,
      expiresAt: iat.add(_credentialLifetime),
      holderKeyJwk: _holderPublicJwk,
      statusListUri: _statusListUri,
      statusListIndex: statusIndex,
      // Sorted so the digest order reveals nothing about claim order.
      disclosureDigests: disclosures.map((d) => d.digest).toList()..sort(),
      keyId: _kid,
    );
    final header = {...envelope.toJoseHeaderJson(), 'typ': typ};
    return _IssuedCredential(
      type: type,
      jti: jti,
      statusIndex: statusIndex,
      issuedAt: iat,
      issuerSignedJwt: _signJws(_key, header, envelope.toJson()),
      disclosures: disclosures,
    );
  }
}

class _JoseHolderSigner implements HolderKeySigner {
  _JoseHolderSigner(this._key, Map<String, Object?> publicJwk)
      : publicKeyJwk = {
          'kty': publicJwk['kty'],
          'crv': publicJwk['crv'],
          'x': publicJwk['x'],
          'y': publicJwk['y'],
        };

  final JsonWebKey _key;

  @override
  final Map<String, Object?> publicKeyJwk;

  @override
  String get algorithm => 'ES256';

  @override
  Future<Uint8List> sign(Uint8List signingInput) async =>
      Uint8List.fromList(_key.sign(signingInput, algorithm: 'ES256'));
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}

class _PresentationVector {
  _PresentationVector({
    required this.file,
    required this.credential,
    required this.claims,
    required this.text,
  });

  final String file;
  final _IssuedCredential credential;
  final Set<String> claims;
  final String text;
}

class _InvalidCase {
  _InvalidCase({
    required this.name,
    required this.description,
    required this.expectedFailure,
    required this.presentation,
    this.statusListFile,
    this.statusList,
  });

  final String name;
  final String description;
  final VerificationFailure expectedFailure;
  final String presentation;
  final String? statusListFile;
  final String? statusList;

  String get file => 'invalid/$name.txt';
}

Future<String> _present(
  _IssuedCredential credential,
  Set<String> claims,
  HolderKeySigner signer,
  DateTime proofTime,
) async {
  final selected = DisclosureSelector.select(
    heldDisclosures: credential.disclosures,
    approvedClaimNames: claims,
  );
  final keyBindingJwt = await KeyBindingJwtBuilder(
    signer: signer,
    clock: _FixedClock(proofTime),
  ).build(
    issuerSignedJwt: credential.issuerSignedJwt,
    selectedDisclosures: selected,
    audience: _audience,
  );
  return Presentation.fromSelectedDisclosures(
    issuerSignedJwt: credential.issuerSignedJwt,
    selectedDisclosures: selected,
    keyBindingJwt: keyBindingJwt,
  ).toCompactSerialization();
}

/// Replaces the role disclosure's value, keeping its salt and the original
/// Key Binding JWT, as an attacker editing a presentation would.
String _tamperRole(String presentation) {
  final parsed = Presentation.parseCompactSerialization(presentation);
  const codec = SdJwtDisclosureCodec();
  final original = parsed.disclosures.single;
  final tampered = codec.encode(
    Disclosure(
      salt: original.salt,
      claimName: original.claimName,
      claimValue: 'FacultyMember',
    ),
  );
  return '${parsed.issuerSignedJwt}~${tampered.encoded}~'
      '${parsed.keyBindingJwt}';
}

String _statusList({
  required JsonWebKey key,
  required String kid,
  required DateTime signedAt,
  required Set<int> revokedIndexes,
}) {
  // 16 bytes = 128 one-bit entries; bit i is byte i ~/ 8, position i % 8
  // counted from the least significant bit (Token Status List layout).
  final bits = Uint8List(16);
  for (final index in revokedIndexes) {
    bits[index ~/ 8] |= 1 << (index % 8);
  }
  return _signJws(
    key,
    {'alg': 'ES256', 'kid': kid, 'typ': 'statuslist+jwt'},
    {
      'iss': _issuer,
      'sub': _statusListUri,
      'iat': _seconds(signedAt),
      'ttl': _statusListTtlSeconds,
      'status_list': {
        'bits': 1,
        'lst': _b64(ZLibEncoder().convert(bits)),
      },
    },
  );
}

String _signJws(
  JsonWebKey key,
  Map<String, Object?> header,
  Map<String, Object?> claims,
) {
  final builder = JsonWebSignatureBuilder()..jsonContent = claims;
  for (final entry in header.entries) {
    builder.setProtectedHeader(entry.key, entry.value);
  }
  builder.addRecipient(key, algorithm: 'ES256');
  return builder.build().toCompactSerialization();
}

/// A deterministic 128-bit salt, labelled so it is obviously test material.
String _salt(CredentialType type, String claimName) => _b64(
      sha256
          .convert(utf8.encode('ciw-test-vector-salt:${type.name}:$claimName'))
          .bytes
          .sublist(0, 16),
    );

/// Loads a private JWK for signing, without `kid`, so the JOSE library cannot
/// add header members on its own; headers are always set explicitly.
JsonWebKey _signingKey(Map<String, Object?> jwk) => JsonWebKey.fromJson({
      for (final entry in jwk.entries)
        if (entry.key != 'kid') entry.key: entry.value,
    });

String _fileStem(CredentialType type) => switch (type) {
      CredentialType.student => 'student',
      CredentialType.facultyStaff => 'faculty_staff',
      CredentialType.residence => 'residence',
    };

String _readme(
  List<_PresentationVector> presentations,
  List<_InvalidCase> invalidCases,
) {
  final sizes = presentations
      .map((p) => '| `${p.file}` | ${p.credential.type.name} | '
          '${p.claims.map((c) => '`$c`').join(', ')} | '
          '${utf8.encode(p.text).length} |')
      .join('\n');
  final invalid = invalidCases
      .map((c) => '| `${c.file}` | `${c.expectedFailure.name}` | '
          '${c.description} |')
      .join('\n');
  return '''# Channel i Wallet test vectors

Shared, published fixtures for the credential and presentation format. The
`credential_core` package tests verify them, the issuer backend's tests will
too, and reviewers can use them to check any verifier independently.

> **Generated file.** Regenerate with `dart run tool/generate_vectors.dart`
> from `packages/credential_core`. Payloads are deterministic; ECDSA
> signatures change on every run.

## Keys (`keys/`) — test material only

All keys here are public on purpose and have no security value. Never use them
for real credentials or devices.

- `issuer_public_jwk.json` / `issuer_test_private_jwk.json`: the RFC 7515
  Appendix A.3 P-256 example key. Its `kid` is its RFC 7638 thumbprint.
- `device_public_jwk.json` / `device_test_private_jwk.json`: a separate P-256
  key used as the holder device key (`cnf.jwk`).

## Fixed values

- Issuer `$_issuer`, audience `$_audience`, Status List `$_statusListUri`.
- Verification time `${_iso(_now)}`; Status List signed
  `${_iso(_statusListSignedAt)}` and downloaded `${_iso(_statusListRetrievedAt)}`.
- Credentials issued `${_iso(_credentialIssuedAt)}` with a
  ${_credentialLifetime.inDays}-day lifetime. Issuer JWT header `typ` is
  `$credentialJwtType`.
- Salts are the first 16 bytes of SHA-256 over
  `ciw-test-vector-salt:<type>:<claim>`; `photo_hash` values hash placeholder
  bytes `ciw-test-vector-photo:<person>`.
- `metadata.json` lists every credential, Status List index, and presentation.

## Valid presentations (`valid/`)

Each verifies at the fixed time against `valid/status_list.txt` (index 1 is
revoked; no `exp`). Sizes are the compact serialization in UTF-8 bytes, before
QR encoding.

| File | Credential | Disclosed claims | Bytes |
|---|---|---|---|
$sizes

`valid/credential_*.txt` hold what the wallet receives from the issuer
(`<issuer-signed-JWT>~<all disclosures>~`), and
`valid/disclosures_student.json` lists each Student disclosure's salt,
encoding, and digest.

## Invalid presentations (`invalid/`)

`invalid/manifest.json` maps each case to the Status List to use and the
failure a verifier must report.

| File | Expected failure | Case |
|---|---|---|
$invalid

## Device enrolment proofs (`enrolment/`)

`valid_proof.txt` is an `enrol+jwt` built by `EnrolmentProofBuilder` with the
device test key, for audience `$_issuer` and the nonce in `manifest.json`,
at the fixed verification time. The other files are invalid proofs; the
manifest gives the error the issuer must report for each.

## Issuer-generated vectors (`backend/`)

Credentials issued by the Python backend for the fictional demo people, signed
with the same test issuer key. The Dart package verifies them to prove the
issuer and `credential_core` agree; see `backend/README.md` in this folder.
Regenerate them from `backend/` with
`uv run python manage.py generate_backend_vectors`.
''';
}

Map<String, Object?> _readJson(String path) =>
    (jsonDecode(File('${_root.path}$path').readAsStringSync()) as Map)
        .cast<String, Object?>();

final _writtenPaths = <String>{};

void _write(String path, String content) {
  // Two vectors sharing a file name would silently overwrite each other.
  if (!_writtenPaths.add(path)) {
    throw StateError('Vector path written twice in one run: $path');
  }
  final file = File('${_root.path}$path');
  file.parent.createSync(recursive: true);
  file.writeAsStringSync(content.endsWith('\n') ? content : '$content\n');
}

String _prettyJson(Object value) =>
    const JsonEncoder.withIndent('  ').convert(value);

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

int _seconds(DateTime value) => value.millisecondsSinceEpoch ~/ 1000;

String _iso(DateTime value) =>
    value.toUtc().toIso8601String().replaceFirst('.000', '');
