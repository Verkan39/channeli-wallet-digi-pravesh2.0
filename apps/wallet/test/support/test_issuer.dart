import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';

/// The repository's shared vectors (`flutter test` runs in apps/wallet).
const testVectorsPath = '../../test-vectors';

Map<String, Object?> readVectorJson(String relativePath) => (jsonDecode(
  File('$testVectorsPath/$relativePath').readAsStringSync(),
) as Map).cast();

String readVectorText(String relativePath) =>
    File('$testVectorsPath/$relativePath').readAsStringSync().trim();

/// Signs credentials exactly as the backend does (`typ: ciw+sd-jwt`, ES256,
/// salted SHA-256 disclosures), with the public test issuer key from
/// test-vectors/keys. Lets the fake backend issue credentials bound to any
/// test device key, with any dates.
class TestIssuer {
  static const issuer = 'https://issuer.example';
  static final publicJwk = readVectorJson('keys/issuer_public_jwk.json');
  static final _privateJwk = readVectorJson(
    'keys/issuer_test_private_jwk.json',
  );
  static final _random = Random(7);
  static const _codec = SdJwtDisclosureCodec();

  static String issue({
    required Map<String, Object?> holderJwk,
    required Map<String, Object?> claims,
    required String jti,
    required DateTime issuedAt,
    required DateTime expiresAt,
    int statusIndex = 1,
    Map<String, Object?>? signingJwk,
  }) {
    final disclosures = [
      for (final e in claims.entries)
        _codec.encode(
          Disclosure(salt: _salt(), claimName: e.key, claimValue: e.value),
        ),
    ];
    final envelope = CredentialEnvelope(
      issuer: issuer,
      jti: jti,
      issuedAt: issuedAt,
      expiresAt: expiresAt,
      holderKeyJwk: holderJwk,
      statusListUri: '$issuer/status/1',
      statusListIndex: statusIndex,
      disclosureDigests: [for (final d in disclosures) d.digest],
      keyId: publicJwk['kid']! as String,
    );
    final key = JsonWebKey.fromJson({
      for (final e in (signingJwk ?? _privateJwk).entries)
        if (e.key != 'kid') e.key: e.value,
    });
    final builder = JsonWebSignatureBuilder()..jsonContent = envelope.toJson();
    envelope.toJoseHeaderJson().forEach(builder.setProtectedHeader);
    builder.addRecipient(key, algorithm: 'ES256');
    final jwt = builder.build().toCompactSerialization();
    return '$jwt~${disclosures.map((d) => d.encoded).join('~')}~';
  }

  static String _salt() => base64Url
      .encode(List.generate(16, (_) => _random.nextInt(256)))
      .replaceAll('=', '');
}

/// Aarav's claims, as in test-vectors/backend/metadata.json.
const aaravStudent = {
  'role': 'Student',
  'degree': 'B.Tech',
  'branch': 'Computer Science and Engineering',
  'department': 'Computer Science and Engineering',
  'current_year': 3,
  'enrolment_number': '23114001',
  'photo_hash': 'vRX-9GEsT3dKvAtygsSn4u23FSKrVJIRwMxDM346bBE',
};

const aaravResidence = {
  'hostel_name': 'Rajendra Bhawan',
  'room_number': 'A-101',
  'photo_hash': 'vRX-9GEsT3dKvAtygsSn4u23FSKrVJIRwMxDM346bBE',
};

class FixedClock implements Clock {
  FixedClock(this.time);
  DateTime time;

  @override
  DateTime now() => time;

  void advance(Duration d) => time = time.add(d);
}
