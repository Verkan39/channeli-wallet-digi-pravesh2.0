import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:crypto/crypto.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/test_vectors.dart';

/// Verifies credentials issued by the Python backend
/// (`test-vectors/backend/`), proving the issuer and this package agree.
void main() {
  final metadata = readVectorJson('backend/metadata.json');
  final issuerKey = readVectorJson('keys/issuer_public_jwk.json');
  final deviceKey = readVectorJson('keys/device_public_jwk.json');
  final deviceSigner = _DeviceSigner(
    readVectorJson('keys/device_test_private_jwk.json'),
    deviceKey,
  );
  final now = DateTime.parse(metadata['verification_time'] as String);
  final retrievedAt =
      DateTime.parse(metadata['status_list_retrieved_at'] as String);
  final statusList = readVectorText(metadata['status_list'] as String);
  final people =
      (metadata['people'] as List).cast<Map<String, Object?>>().toList();

  test('were signed by the published test issuer key', () {
    expect(metadata['issuer_kid'], issuerKey['kid']);
  });

  test('come with a backend-signed Status List the verifier trusts', () async {
    final revokedEntries = [
      for (final person in people)
        for (final c
            in (person['credentials'] as List).cast<Map<String, Object?>>())
          if (c['revoked'] == true) c,
    ];
    expect(revokedEntries, hasLength(1));
    for (final person in people) {
      for (final c
          in (person['credentials'] as List).cast<Map<String, Object?>>()) {
        final outcome =
            await StatusListVerifier(clock: _FixedClock(now)).verify(
          compactStatusListJwt: statusList,
          retrievedAt: retrievedAt,
          trustedKeys: [issuerKey],
          expectedIssuer: metadata['issuer'] as String,
          expectedStatusListUri: metadata['status_list_uri'] as String,
          statusIndex: c['status_list_index'] as int,
        );
        expect(
          outcome.failure,
          c['revoked'] == true ? VerificationFailure.revoked : isNull,
          reason: '${c['file']}',
        );
      }
    }
  });

  test('give the graduate and the guest no credentials', () {
    for (final subject in ['ciw-demo-rohan', 'ciw-demo-guest']) {
      final person = people.singleWhere((p) => p['subject'] == subject);
      expect(person['credentials'], isEmpty, reason: subject);
    }
  });

  test('give a person with two staff roles two Faculty/Staff credentials', () {
    final anil = people.singleWhere((p) => p['subject'] == 'ciw-demo-anil');
    final roles = (anil['credentials'] as List)
        .cast<Map<String, Object?>>()
        .map((c) => (c['claims'] as Map)['role'])
        .toSet();
    expect(roles, {'FacultyMember', 'NonTeachingStaff'});
  });

  for (final person in people) {
    final photoHash = base64Url
        .encode(
          sha256
              .convert(
                File('$testVectorsPath/${person['photo']}').readAsBytesSync(),
              )
              .bytes,
        )
        .replaceAll('=', '');

    for (final entry
        in (person['credentials'] as List).cast<Map<String, Object?>>()) {
      final file = entry['file'] as String;
      final type = CredentialType.values.byName(
        entry['credential_type'] as String,
      );
      final expectedClaims = (entry['claims'] as Map).cast<String, Object?>();

      test('$file is a valid, device-bound credential with the expected claims',
          () async {
        final sdJwt = SdJwt.parse(readVectorText(file));
        final result = await IssuerJwtVerifier(clock: _FixedClock(now)).verify(
          compactJwt: sdJwt.issuerSignedJwt,
          trustedKeys: [issuerKey],
          expectedIssuer: metadata['issuer'] as String,
        );

        expect(result.isValid, isTrue, reason: '${result.outcome.failure}');
        final envelope = result.verifiedJwt!.envelope;
        expect(envelope.jti, entry['jti']);
        expect(jwkThumbprint(envelope.holderKeyJwk), jwkThumbprint(deviceKey));
        expect(
          envelope.disclosureDigests.toSet(),
          sdJwt.disclosures.map((d) => d.digest).toSet(),
        );
        final claims = {
          for (final d in sdJwt.disclosures)
            d.disclosure.claimName: d.disclosure.claimValue,
        };
        expect(claims, expectedClaims);
        claims.forEach(type.validateClaimValue);
        expect(claims['photo_hash'], photoHash);
      });

      test('$file is accepted by the wallet as its own credential', () async {
        final result = await IssuedCredentialVerifier(
          clock: _FixedClock(now),
        ).verify(
          compactSdJwt: readVectorText(file),
          trustedIssuerKeys: [issuerKey],
          expectedIssuer: metadata['issuer'] as String,
          holderPublicJwk: deviceKey,
        );

        expect(result.isValid, isTrue, reason: '${result.outcome.failure}');
        expect(result.credential!.credentialType, type);
        expect(result.credential!.claims, expectedClaims);
      });

      final revoked = entry['revoked'] == true;
      test(
          '$file presentation is '
          '${revoked ? 'rejected as revoked' : 'accepted'} by the full verifier',
          () async {
        final sdJwt = SdJwt.parse(readVectorText(file));
        final keyBindingJwt = await KeyBindingJwtBuilder(
          signer: deviceSigner,
          clock: _FixedClock(now),
        ).build(
          issuerSignedJwt: sdJwt.issuerSignedJwt,
          selectedDisclosures: sdJwt.disclosures,
          audience: metadata['audience'] as String,
        );
        final presentation = Presentation.fromSelectedDisclosures(
          issuerSignedJwt: sdJwt.issuerSignedJwt,
          selectedDisclosures: sdJwt.disclosures,
          keyBindingJwt: keyBindingJwt,
        ).toCompactSerialization();

        final result = await PresentationVerifier(clock: _FixedClock(now))
            .verifyPresentation(
          compactPresentation: presentation,
          trustedIssuerKeys: [issuerKey],
          expectedIssuer: metadata['issuer'] as String,
          expectedAudience: metadata['audience'] as String,
          compactStatusListJwt: statusList,
          statusListRetrievedAt: retrievedAt,
        );

        if (revoked) {
          expect(result.failure, VerificationFailure.revoked);
        } else {
          expect(result.isValid, isTrue, reason: '${result.failure}');
          expect(result.claims, expectedClaims);
          expect(result.credentialType, type);
        }
      });
    }
  }
}

class _DeviceSigner implements HolderKeySigner {
  _DeviceSigner(Map<String, Object?> privateJwk, this.publicKeyJwk)
      : _key = JsonWebKey.fromJson(Map<String, dynamic>.from(privateJwk));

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
