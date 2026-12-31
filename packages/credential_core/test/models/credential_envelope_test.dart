import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('CredentialEnvelope', () {
    final issuedAt = DateTime.utc(2026, 1, 1);
    final expiresAt = DateTime.utc(2026, 1, 31);

    CredentialEnvelope createEnvelope({
      DateTime? issuedAt,
      DateTime? expiresAt,
      int statusListIndex = 42,
    }) =>
        CredentialEnvelope(
          issuer: 'https://issuer.example',
          jti: 'credential-123',
          issuedAt: issuedAt ?? DateTime.utc(2026, 1, 1),
          expiresAt: expiresAt ?? DateTime.utc(2026, 1, 31),
          holderKeyJwk: const {
            'kty': 'EC',
            'crv': 'P-256',
            'x': 'test-x',
            'y': 'test-y',
          },
          statusListUri: 'https://issuer.example/status/1',
          statusListIndex: statusListIndex,
          disclosureDigests: const ['digest-one', 'digest-two'],
          keyId: 'issuer-key-1',
        );

    test('serializes payload and JOSE header separately and parses back', () {
      final envelope = createEnvelope(issuedAt: issuedAt, expiresAt: expiresAt);

      final parsed = CredentialEnvelope.fromJson(
        envelope.toJson(),
        keyId: 'issuer-key-1',
        signingAlgorithm: 'ES256',
      );

      expect(parsed.issuer, envelope.issuer);
      expect(parsed.jti, 'credential-123');
      expect(parsed.issuedAt, issuedAt);
      expect(parsed.expiresAt, expiresAt);
      expect(parsed.holderKeyJwk, envelope.holderKeyJwk);
      expect(parsed.statusListUri, envelope.statusListUri);
      expect(parsed.statusListIndex, 42);
      expect(parsed.disclosureDigests, envelope.disclosureDigests);
      expect(envelope.toJoseHeaderJson(), {
        'alg': 'ES256',
        'kid': 'issuer-key-1',
        'typ': 'ciw+sd-jwt',
      });
    });

    test('rejects an expiry that is not later than issuance', () {
      expect(
        () => createEnvelope(
          issuedAt: expiresAt,
          expiresAt: issuedAt,
        ),
        throwsArgumentError,
      );
    });

    test('rejects an empty credential ID', () {
      expect(
        () => CredentialEnvelope(
          issuer: 'https://issuer.example',
          jti: '',
          issuedAt: DateTime.utc(2026, 1, 1),
          expiresAt: DateTime.utc(2026, 1, 31),
          holderKeyJwk: const {'kty': 'EC'},
          statusListUri: 'https://issuer.example/status/1',
          statusListIndex: 42,
          disclosureDigests: const [],
          keyId: 'issuer-key-1',
        ),
        throwsArgumentError,
      );
    });

    test('rejects a negative status-list index', () {
      expect(() => createEnvelope(statusListIndex: -1), throwsArgumentError);
    });

    test('rejects malformed or missing payload fields', () {
      final json = createEnvelope().toJson()..remove('iss');
      expect(
        () => CredentialEnvelope.fromJson(json, keyId: 'issuer-key-1'),
        throwsFormatException,
      );

      final missingId = createEnvelope().toJson()..remove('jti');
      expect(
        () => CredentialEnvelope.fromJson(missingId, keyId: 'issuer-key-1'),
        throwsFormatException,
      );

      final malformedDigests = createEnvelope().toJson()..['_sd'] = 'not-list';
      expect(
        () => CredentialEnvelope.fromJson(
          malformedDigests,
          keyId: 'issuer-key-1',
        ),
        throwsFormatException,
      );
    });
  });
}
