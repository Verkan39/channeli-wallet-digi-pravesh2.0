import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

final _vectors = Directory('test/vectors');

void main() {
  final metadata = _readJson('metadata.json');
  final issuerKey = _readJson('issuer_public_jwk.json');
  final holderPrivateKey = JsonWebKey.fromJson(
    Map<String, dynamic>.from(_readJson('device_test_private_jwk.json')),
  );
  final presentation = _readText('presentation_sd_jwt_kb.txt');
  final statusList = _readText('status_list_jwt.txt');
  final now = DateTime.parse(metadata['verification_time'] as String);
  final retrievedAt =
      DateTime.parse(metadata['status_list_retrieved_at'] as String);

  test('published fixed-key presentation verifies through the public API',
      () async {
    final verifier = PresentationVerifier(clock: _FixedClock(now));
    final outcome = await verifier.verify(
      compactPresentation: presentation,
      trustedIssuerKeys: [issuerKey],
      expectedIssuer: metadata['issuer'] as String,
      expectedAudience: metadata['audience'] as String,
      compactStatusListJwt: statusList,
      statusListRetrievedAt: retrievedAt,
    );

    expect(outcome.isValid, isTrue);
  });

  test('published vector detects tampering with the signed holder proof',
      () async {
    final parts = presentation.split('~');
    final jwtParts = parts.last.split('.');
    final signature = jwtParts[2];
    jwtParts[2] = '${signature[0] == 'A' ? 'B' : 'A'}${signature.substring(1)}';
    parts[parts.length - 1] = jwtParts.join('.');

    final outcome = await PresentationVerifier(clock: _FixedClock(now)).verify(
      compactPresentation: parts.join('~'),
      trustedIssuerKeys: [issuerKey],
      expectedIssuer: metadata['issuer'] as String,
      expectedAudience: metadata['audience'] as String,
      compactStatusListJwt: statusList,
      statusListRetrievedAt: retrievedAt,
    );

    expect(outcome.failure, VerificationFailure.invalidKeyBindingProof);
  });

  test('rejects a changed issuer signature before later verification stages',
      () async {
    final altered = _alterJwtSignature(presentation.split('~').first);
    final outcome = await _verify(
      compactPresentation: presentation.replaceFirst(
        presentation.split('~').first,
        altered,
      ),
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: statusList,
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.invalidSignature);
  });

  test('rejects a changed disclosure after issuer signature verification',
      () async {
    final parsed = Presentation.parseCompactSerialization(presentation);
    final first = const SdJwtDisclosureCodec().encode(
      Disclosure(
        salt: parsed.disclosures.first.salt,
        claimName: parsed.disclosures.first.claimName,
        claimValue: 'Altered Student',
      ),
    );
    final changed = Presentation.fromSelectedDisclosures(
      issuerSignedJwt: parsed.issuerSignedJwt,
      selectedDisclosures: [
        first,
        ...parsed.encodedDisclosures.skip(1).map(
              const SdJwtDisclosureCodec().parseAndDigest,
            ),
      ],
      keyBindingJwt: parsed.keyBindingJwt,
    ).toCompactSerialization();

    final outcome = await _verify(
      compactPresentation: changed,
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: statusList,
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.disclosureMismatch);
  });

  test('rejects a validly signed holder proof with an incorrect sd_hash',
      () async {
    final parsed = Presentation.parseCompactSerialization(presentation);
    final keyBinding = _signedKeyBindingJwt(
      key: holderPrivateKey,
      sdHash: 'deliberately-wrong-hash',
      audience: metadata['audience'] as String,
      issuedAt: now,
    );
    final altered = Presentation.fromSelectedDisclosures(
      issuerSignedJwt: parsed.issuerSignedJwt,
      selectedDisclosures: parsed.encodedDisclosures.map(
        const SdJwtDisclosureCodec().parseAndDigest,
      ),
      keyBindingJwt: keyBinding,
    ).toCompactSerialization();

    final outcome = await _verify(
      compactPresentation: altered,
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: statusList,
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.invalidKeyBindingProof);
  });

  test('rejects wrong audience after holder proof verification', () async {
    final altered = await _withKeyBindingClaims(
      presentation: presentation,
      key: holderPrivateKey,
      audience: 'another-verifier',
      issuedAt: now,
    );
    final outcome = await _verify(
      compactPresentation: altered,
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: statusList,
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.wrongAudience);
  });

  test('rejects stale holder iat after proof verification', () async {
    final altered = await _withKeyBindingClaims(
      presentation: presentation,
      key: holderPrivateKey,
      audience: metadata['audience'] as String,
      issuedAt: now.subtract(const Duration(seconds: 31)),
    );
    final outcome = await _verify(
      compactPresentation: altered,
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: statusList,
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.staleProof);
  });

  test('rejects a changed Status List signature after earlier stages pass',
      () async {
    final outcome = await _verify(
      compactPresentation: presentation,
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: _alterJwtSignature(statusList),
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.invalidSignature);
  });

  test('rejects a revoked status index after earlier stages pass', () async {
    final revokedStatusList = _signedJwt(
      key: holderPrivateKey,
      header: {
        'alg': 'ES256',
        'kid': issuerKey['kid'],
        'typ': 'statuslist+jwt',
      },
      claims: {
        'iss': metadata['issuer'],
        'sub': metadata['status_list_uri'],
        'iat':
            now.subtract(const Duration(minutes: 10)).millisecondsSinceEpoch ~/
                1000,
        'exp': now.add(const Duration(days: 1)).millisecondsSinceEpoch ~/ 1000,
        'ttl': 86400,
        'status_list': {
          'bits': 1,
          'lst': _encodeBase64Url(ZLibEncoder().convert([1])),
        },
      },
    );
    final outcome = await _verify(
      compactPresentation: presentation,
      issuerKey: issuerKey,
      metadata: metadata,
      statusList: revokedStatusList,
      retrievedAt: retrievedAt,
      now: now,
    );

    expect(outcome.failure, VerificationFailure.revoked);
  });
}

Future<VerificationOutcome> _verify({
  required String compactPresentation,
  required Map<String, Object?> issuerKey,
  required Map<String, Object?> metadata,
  required String statusList,
  required DateTime retrievedAt,
  required DateTime now,
}) =>
    PresentationVerifier(clock: _FixedClock(now)).verify(
      compactPresentation: compactPresentation,
      trustedIssuerKeys: [issuerKey],
      expectedIssuer: metadata['issuer'] as String,
      expectedAudience: metadata['audience'] as String,
      compactStatusListJwt: statusList,
      statusListRetrievedAt: retrievedAt,
    );

Future<String> _withKeyBindingClaims({
  required String presentation,
  required JsonWebKey key,
  required String audience,
  required DateTime issuedAt,
}) async {
  final parsed = Presentation.parseCompactSerialization(presentation);
  final selected = parsed.encodedDisclosures
      .map(const SdJwtDisclosureCodec().parseAndDigest)
      .toList();
  final keyBindingJwt = await KeyBindingJwtBuilder(
    signer: _TestHolderSigner(key),
    clock: _FixedClock(issuedAt),
  ).build(
    issuerSignedJwt: parsed.issuerSignedJwt,
    selectedDisclosures: selected,
    audience: audience,
  );
  return Presentation.fromSelectedDisclosures(
    issuerSignedJwt: parsed.issuerSignedJwt,
    selectedDisclosures: selected,
    keyBindingJwt: keyBindingJwt,
  ).toCompactSerialization();
}

String _signedKeyBindingJwt({
  required JsonWebKey key,
  required String sdHash,
  required String audience,
  required DateTime issuedAt,
}) =>
    _signedJwt(
      key: key,
      header: {'typ': 'kb+jwt', 'alg': 'ES256'},
      claims: {
        'sd_hash': sdHash,
        'aud': audience,
        'iat': issuedAt.millisecondsSinceEpoch ~/ 1000,
      },
    );

String _signedJwt({
  required JsonWebKey key,
  required Map<String, Object?> header,
  required Map<String, Object?> claims,
}) {
  final builder = JsonWebSignatureBuilder()..jsonContent = claims;
  for (final entry in header.entries) {
    builder.setProtectedHeader(entry.key, entry.value);
  }
  builder.addRecipient(key, algorithm: 'ES256');
  return builder.build().toCompactSerialization();
}

String _alterJwtSignature(String jwt) {
  final parts = jwt.split('.');
  final signature = parts[2];
  parts[2] = '${signature[0] == 'A' ? 'B' : 'A'}${signature.substring(1)}';
  return parts.join('.');
}

String _encodeBase64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

class _TestHolderSigner implements HolderKeySigner {
  const _TestHolderSigner(this.key);

  final JsonWebKey key;

  @override
  String get algorithm => 'ES256';

  @override
  Map<String, Object?> get publicKeyJwk => {
        'kty': 'EC',
        'crv': 'P-256',
        'x': key.toJson()['x'] as String,
        'y': key.toJson()['y'] as String,
      };

  @override
  Future<Uint8List> sign(Uint8List signingInput) async =>
      Uint8List.fromList(key.sign(signingInput, algorithm: 'ES256'));
}

String _readText(String name) =>
    File('${_vectors.path}/$name').readAsStringSync().trim();

Map<String, Object?> _readJson(String name) =>
    (jsonDecode(_readText(name)) as Map).cast<String, Object?>();

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
