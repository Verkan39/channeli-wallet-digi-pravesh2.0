import 'dart:convert';

import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

final _metadata = readVectorJson('metadata.json');
final _issuerKey = readVectorJson('keys/issuer_public_jwk.json');
final _deviceKey = readVectorJson('keys/device_public_jwk.json');
final _now = DateTime.parse(_metadata['verification_time'] as String);
final _retrievedAt =
    DateTime.parse(_metadata['status_list_retrieved_at'] as String);

/// Runs every published vector through the real verifier with real ES256
/// signatures, exactly as an independent reviewer would.
void main() {
  group('published keys', () {
    test('issuer kid is the issuer key thumbprint', () {
      expect(_issuerKey['kid'], jwkThumbprint(_issuerKey));
      expect(_metadata['issuer_kid'], _issuerKey['kid']);
    });

    test('issuer and device keys are different keys', () {
      expect(jwkThumbprint(_deviceKey), isNot(jwkThumbprint(_issuerKey)));
    });
  });

  group('valid presentations', () {
    final presentations =
        (_metadata['valid_presentations'] as List).cast<Map<String, Object?>>();

    test('the metadata lists at least one presentation per credential type',
        () {
      expect(
        presentations.map((p) => p['credential_type']).toSet(),
        CredentialType.values.map((type) => type.name).toSet(),
      );
    });

    for (final entry in presentations) {
      final file = entry['file'] as String;

      test('$file verifies', () async {
        final outcome = await _verify(
          readVectorText(file),
          readVectorText('valid/status_list.txt'),
        );

        expect(outcome.isValid, isTrue, reason: '${outcome.failure}');
      });

      test('$file discloses exactly the listed claims', () {
        final presentation =
            Presentation.parseCompactSerialization(readVectorText(file));

        expect(
          presentation.disclosures.map((d) => d.claimName).toSet(),
          (entry['disclosed_claims'] as List).cast<String>().toSet(),
        );
      });

      test('$file has the size reported in the metadata', () {
        expect(utf8.encode(readVectorText(file)).length, entry['utf8_bytes']);
      });
    }
  });

  group('invalid presentations', () {
    final cases = (readVectorJson('invalid/manifest.json')['cases'] as List)
        .cast<Map<String, Object?>>();

    test('cover the assignment evaluation failures', () {
      expect(
        cases.map((c) => c['expected_failure']).toSet(),
        containsAll([
          'disclosureMismatch',
          'staleProof',
          'invalidKeyBindingProof',
          'expired',
          'revoked',
          'invalidSignature',
          'staleStatusList',
        ]),
      );
    });

    for (final entry in cases) {
      test('${entry['name']} is rejected as ${entry['expected_failure']}',
          () async {
        final outcome = await _verify(
          readVectorText(entry['presentation'] as String),
          readVectorText(entry['status_list'] as String),
        );

        expect(outcome.isValid, isFalse);
        expect(outcome.failure?.name, entry['expected_failure']);
      });
    }
  });

  group('issued credentials', () {
    final credentials =
        (_metadata['credentials'] as List).cast<Map<String, Object?>>();

    for (final entry in credentials) {
      final file = entry['file'] as String;
      final type = CredentialType.values.byName(
        entry['credential_type'] as String,
      );

      test('$file is a typed, device-bound credential with valid claims',
          () async {
        final sdJwt = SdJwt.parse(readVectorText(file));
        final result = await IssuerJwtVerifier(clock: _FixedClock(_now)).verify(
          compactJwt: sdJwt.issuerSignedJwt,
          trustedKeys: [_issuerKey],
          expectedIssuer: _metadata['issuer'] as String,
        );

        expect(result.isValid, isTrue, reason: '${result.outcome.failure}');
        final verified = result.verifiedJwt!;
        expect(verified.protectedHeader['typ'], credentialJwtType);
        expect(verified.envelope.jti, entry['jti']);
        expect(verified.envelope.statusListIndex, entry['status_list_index']);
        expect(
          jwkThumbprint(verified.envelope.holderKeyJwk),
          jwkThumbprint(_deviceKey),
        );

        // Every claim of the type is disclosed, each digest is signed, and
        // each value follows the documented value rules.
        expect(
          sdJwt.disclosures.map((d) => d.disclosure.claimName).toSet(),
          type.claimNames,
        );
        expect(
          verified.envelope.disclosureDigests.toSet(),
          sdJwt.disclosures.map((d) => d.digest).toSet(),
        );
        for (final d in sdJwt.disclosures) {
          type.validateClaimValue(
              d.disclosure.claimName, d.disclosure.claimValue);
        }
      });
    }

    test('disclosures_student.json reproduces each encoding and digest', () {
      const codec = SdJwtDisclosureCodec();
      final entries = readVectorJsonList('valid/disclosures_student.json')
          .cast<Map<String, Object?>>();

      for (final entry in entries) {
        final encoded = codec.encode(
          Disclosure(
            salt: entry['salt'] as String,
            claimName: entry['claim'] as String,
            claimValue: entry['value'],
          ),
        );
        expect(encoded.encoded, entry['encoded'], reason: '${entry['claim']}');
        expect(encoded.digest, entry['digest'], reason: '${entry['claim']}');
        expect(
          base64Url.decode(base64Url.normalize(entry['salt'] as String)),
          hasLength(16),
          reason: 'salt for ${entry['claim']} must be 128 bits',
        );
      }
    });
  });

  group('status list', () {
    test('omits exp, as the profile requires', () {
      final payload = readVectorText('valid/status_list.txt').split('.')[1];
      final claims = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(payload))),
      ) as Map<String, Object?>;

      expect(claims.containsKey('exp'), isFalse);
      expect(claims['ttl'], 86400);
    });
  });
}

Future<VerificationOutcome> _verify(String presentation, String statusList) =>
    PresentationVerifier(clock: _FixedClock(_now)).verify(
      compactPresentation: presentation,
      trustedIssuerKeys: [_issuerKey],
      expectedIssuer: _metadata['issuer'] as String,
      expectedAudience: _metadata['audience'] as String,
      compactStatusListJwt: statusList,
      statusListRetrievedAt: _retrievedAt,
    );

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
