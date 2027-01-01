import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:crypto/crypto.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

import '../support/keys.dart';
import '../support/test_vectors.dart';

const _issuer = 'https://issuer.example';
const _statusListUri = 'https://issuer.example/status/1';
const _audience = 'digipravesh://verifier';
final _metadata = readVectorJson('metadata.json');
final _keyId = (readVectorJson('keys/issuer_public_jwk.json'))['kid'] as String;
final _now = DateTime.parse(_metadata['verification_time'] as String);
final _signature = Uint8List.fromList(List<int>.generate(64, (i) => i + 1));
final _publicJwk = readVectorJson('keys/issuer_public_jwk.json');

void main() {
  test('accepts a valid presentation after all verification stages', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify();

    expect(outcome.isValid, isTrue);
    expect(fixture.jwsVerifier.callCount, 3);
  });

  test('rejects malformed presentation before invoking verifiers', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(
      compactPresentation: 'not-a-presentation',
    );

    expect(outcome.failure, VerificationFailure.malformed);
    expect(fixture.jwsVerifier.callCount, 0);
  });

  test('rejects an unknown issuer signing key before later stages', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(trustedIssuerKeys: const []);

    expect(outcome.failure, VerificationFailure.unknownKey);
    expect(fixture.jwsVerifier.callCount, 0);
  });

  test('rejects an unknown issuer after verifying its signature', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(
      expectedIssuer: 'https://other.example',
    );

    expect(outcome.failure, VerificationFailure.unknownIssuer);
    expect(fixture.jwsVerifier.callCount, 1);
  });

  test('rejects an unsupported issuer algorithm before signature checking',
      () async {
    final fixture = await _Fixture.create(issuerAlgorithm: 'none');

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.unsupportedAlgorithm);
    expect(fixture.jwsVerifier.callCount, 0);
  });

  test('rejects an invalid issuer signature before disclosures or holder proof',
      () async {
    final fixture = await _Fixture.create(failSignatureCall: 1);

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.invalidSignature);
    expect(fixture.jwsVerifier.callCount, 1);
  });

  test('rejects a credential issued beyond the clock-skew allowance', () async {
    final fixture = await _Fixture.create(
      credentialIssuedAt: _now.add(const Duration(minutes: 1)),
      credentialExpiresAt: _now.add(const Duration(days: 2)),
    );

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.notYetValid);
    // Checked after the issuer and holder signatures (assignment order).
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('accepts a credential issued within the clock-skew allowance', () async {
    final fixture = await _Fixture.create(
      credentialIssuedAt: _now.add(const Duration(seconds: 20)),
      credentialExpiresAt: _now.add(const Duration(days: 2)),
    );

    expect((await fixture.verify()).isValid, isTrue);
  });

  test('rejects an expired credential after the holder proof checks', () async {
    final fixture = await _Fixture.create(
      credentialIssuedAt: _now.subtract(const Duration(days: 2)),
      credentialExpiresAt: _now.subtract(const Duration(days: 1)),
    );

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.expired);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('reports tampering before expiry (assignment order)', () async {
    final fixture = await _Fixture.create(
      credentialIssuedAt: _now.subtract(const Duration(days: 2)),
      credentialExpiresAt: _now.subtract(const Duration(days: 1)),
      includeDisclosureDigest: false,
    );

    expect((await fixture.verify()).failure,
        VerificationFailure.disclosureMismatch);
  });

  test('reports a stale proof before expiry (assignment order)', () async {
    final fixture = await _Fixture.create(
      credentialIssuedAt: _now.subtract(const Duration(days: 2)),
      credentialExpiresAt: _now.subtract(const Duration(days: 1)),
      proofIssuedAt: _now.subtract(const Duration(minutes: 2)),
    );

    expect((await fixture.verify()).failure, VerificationFailure.staleProof);
  });

  test('rejects a disclosure absent from the issuer-signed digest list',
      () async {
    final fixture = await _Fixture.create(includeDisclosureDigest: false);

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.disclosureMismatch);
    expect(fixture.jwsVerifier.callCount, 1);
  });

  test('rejects an invalid holder signature before audience and status checks',
      () async {
    final fixture = await _Fixture.create(failSignatureCall: 2);

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.invalidKeyBindingProof);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects a holder proof bound to altered presentation content',
      () async {
    final fixture = await _Fixture.create(sdHashOverride: 'altered-hash');

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.invalidKeyBindingProof);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test(
      'rejects a holder proof signed by a key different from credential cnf.jwk',
      () async {
    final signingKey = generateP256Key();
    final credentialHolderKey = generateP256Key();
    final credentialHolderPublicJwk = _exportPublicJwk(credentialHolderKey);
    final disclosure = const SdJwtDisclosureCodec().encode(
      const Disclosure(
        salt: 'mismatch-test-salt',
        claimName: 'role',
        claimValue: 'Student',
      ),
    );
    final envelope = CredentialEnvelope(
      issuer: _issuer,
      jti: 'mismatched-holder-key-credential',
      issuedAt: _now.subtract(const Duration(days: 1)),
      expiresAt: _now.add(const Duration(days: 1)),
      holderKeyJwk: credentialHolderPublicJwk,
      statusListUri: _statusListUri,
      statusListIndex: 0,
      disclosureDigests: [disclosure.digest],
      keyId: _keyId,
    );
    final issuerJwt = _compactJwt(
      header: {'alg': 'ES256', 'kid': _keyId, 'typ': credentialJwtType},
      claims: envelope.toJson(),
    );
    final sdJwt = SdJwt(
      issuerSignedJwt: issuerJwt,
      disclosures: [disclosure],
    );
    final keyBindingBuilder = JsonWebSignatureBuilder()
      ..setProtectedHeader('typ', 'kb+jwt')
      ..setProtectedHeader('alg', 'ES256')
      ..jsonContent = {
        'sd_hash': _sdHash(sdJwt.toCompactSerialization()),
        'aud': _audience,
        'iat': _now.millisecondsSinceEpoch ~/ 1000,
      }
      ..addRecipient(signingKey, algorithm: 'ES256');
    final keyBindingJwt = keyBindingBuilder.build().toCompactSerialization();
    final compactPresentation =
        '$issuerJwt~${disclosure.encoded}~$keyBindingJwt';
    final signatureVerifier = _IssuerAndStatusAcceptingHolderVerifier();
    final clock = _FixedClock(_now);
    final verifier = PresentationVerifier(
      clock: clock,
      proofVerifier: PresentationProofVerifier(
        issuerJwtVerifier: IssuerJwtVerifier(
          jwsVerifier: signatureVerifier,
          clock: clock,
        ),
        keyBindingJwtVerifier: KeyBindingJwtVerifier(
          jwsVerifier: signatureVerifier,
        ),
      ),
      statusListVerifier: StatusListVerifier(
        jwsVerifier: signatureVerifier,
        clock: clock,
      ),
    );

    final outcome = await verifier.verify(
      compactPresentation: compactPresentation,
      trustedIssuerKeys: [_publicJwk],
      expectedIssuer: _issuer,
      expectedAudience: _audience,
      compactStatusListJwt: _makeStatusListJwt(revoked: false),
      statusListRetrievedAt: _now.subtract(const Duration(minutes: 1)),
    );

    expect(outcome.failure, VerificationFailure.invalidKeyBindingProof);
    expect(signatureVerifier.callCount, 2);
  });

  test('rejects the wrong audience before status verification', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(expectedAudience: 'another-verifier');

    expect(outcome.failure, VerificationFailure.wrongAudience);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects a stale Key Binding JWT before status verification', () async {
    final fixture = await _Fixture.create(
      proofIssuedAt: _now.subtract(const Duration(seconds: 31)),
    );

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.staleProof);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects a future Key Binding JWT outside the allowed skew', () async {
    final fixture = await _Fixture.create(
      proofIssuedAt: _now.add(const Duration(seconds: 31)),
    );

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.staleProof);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects a revoked status index', () async {
    final fixture = await _Fixture.create(revoked: true);

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.revoked);
    expect(fixture.jwsVerifier.callCount, 3);
  });

  test('rejects missing Status List data as unavailable', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(
      overrideStatusList: true,
      statusListJwtOverride: null,
    );

    expect(outcome.failure, VerificationFailure.statusUnavailable);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects a Status List older than the offline freshness policy',
      () async {
    final fixture = await _Fixture.create(
      statusListRetrievedAt: _now.subtract(const Duration(hours: 25)),
    );

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.staleStatusList);
    expect(fixture.jwsVerifier.callCount, 3);
  });

  test('rejects a malformed Status List token', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(
      overrideStatusList: true,
      statusListJwtOverride: 'not-a-jwt',
    );

    expect(outcome.failure, VerificationFailure.malformed);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects an unknown Status List signing key', () async {
    final fixture = await _Fixture.create();

    final outcome = await fixture.verify(trustedStatusListKeys: const []);

    expect(outcome.failure, VerificationFailure.unknownKey);
    expect(fixture.jwsVerifier.callCount, 2);
  });

  test('rejects an invalid Status List signature', () async {
    final fixture = await _Fixture.create(failSignatureCall: 3);

    final outcome = await fixture.verify();

    expect(outcome.failure, VerificationFailure.invalidSignature);
    expect(fixture.jwsVerifier.callCount, 3);
  });
}

class _Fixture {
  _Fixture({
    required this.compactPresentation,
    required this.statusListJwt,
    required this.statusListRetrievedAt,
    required this.jwsVerifier,
  });

  final String compactPresentation;
  final String statusListJwt;
  final DateTime statusListRetrievedAt;
  final _FakeJwsVerifier jwsVerifier;

  static Future<_Fixture> create({
    String issuerAlgorithm = 'ES256',
    DateTime? credentialIssuedAt,
    DateTime? credentialExpiresAt,
    bool includeDisclosureDigest = true,
    DateTime? proofIssuedAt,
    String? proofAudience,
    String? sdHashOverride,
    bool revoked = false,
    DateTime? statusListRetrievedAt,
    int? failSignatureCall,
  }) async {
    final usePublishedVector = issuerAlgorithm == 'ES256' &&
        credentialIssuedAt == null &&
        credentialExpiresAt == null &&
        includeDisclosureDigest &&
        proofIssuedAt == null &&
        proofAudience == null &&
        sdHashOverride == null &&
        !revoked;
    if (usePublishedVector) {
      return _Fixture(
        compactPresentation:
            readVectorText('valid/presentation_student_minimal.txt'),
        statusListJwt: readVectorText('valid/status_list.txt'),
        statusListRetrievedAt: statusListRetrievedAt ??
            DateTime.parse(_metadata['status_list_retrieved_at'] as String),
        jwsVerifier: _FakeJwsVerifier(failAtCall: failSignatureCall),
      );
    }

    final issuerIat =
        credentialIssuedAt ?? _now.subtract(const Duration(days: 1));
    final issuerExp = credentialExpiresAt ?? _now.add(const Duration(days: 1));
    final disclosure = const SdJwtDisclosureCodec().encode(
      const Disclosure(
        salt: 'test-salt',
        claimName: 'role',
        claimValue: 'Student',
      ),
    );
    final envelope = CredentialEnvelope(
      issuer: _issuer,
      jti: 'credential-1',
      issuedAt: issuerIat,
      expiresAt: issuerExp,
      holderKeyJwk: _publicJwk,
      statusListUri: _statusListUri,
      statusListIndex: 0,
      disclosureDigests:
          includeDisclosureDigest ? [disclosure.digest] : const [],
      keyId: _keyId,
    );
    final issuerJwt = _compactJwt(
      header: {
        'alg': issuerAlgorithm,
        'kid': _keyId,
        'typ': credentialJwtType,
      },
      claims: envelope.toJson(),
    );
    final selected = [disclosure];
    final sdJwt = SdJwt(
      issuerSignedJwt: issuerJwt,
      disclosures: selected,
    );
    final keyBindingClaims = <String, Object?>{
      'sd_hash': sdHashOverride ?? _sdHash(sdJwt.toCompactSerialization()),
      'aud': proofAudience ?? _audience,
      'iat': (proofIssuedAt ?? _now).millisecondsSinceEpoch ~/ 1000,
    };
    final keyBindingJwt = await KeyBindingJwtBuilder(
      signer: _FakeHolderSigner(),
      clock: _FixedClock(proofIssuedAt ?? _now),
    ).build(
      issuerSignedJwt: issuerJwt,
      selectedDisclosures: selected,
      audience: proofAudience ?? _audience,
    );
    final finalKeyBindingJwt = sdHashOverride == null
        ? keyBindingJwt
        : _compactJwt(
            header: {'typ': 'kb+jwt', 'alg': 'ES256'},
            claims: keyBindingClaims,
          );
    final compactPresentation =
        '$issuerJwt~${disclosure.encoded}~$finalKeyBindingJwt';
    final statusListJwt = _makeStatusListJwt(revoked: revoked);
    final jwsVerifier = _FakeJwsVerifier(failAtCall: failSignatureCall);

    return _Fixture(
      compactPresentation: compactPresentation,
      statusListJwt: statusListJwt,
      statusListRetrievedAt:
          statusListRetrievedAt ?? _now.subtract(const Duration(minutes: 1)),
      jwsVerifier: jwsVerifier,
    );
  }

  Future<VerificationOutcome> verify({
    String? compactPresentation,
    String expectedIssuer = _issuer,
    String expectedAudience = _audience,
    Iterable<Map<String, Object?>>? trustedIssuerKeys,
    Iterable<Map<String, Object?>>? trustedStatusListKeys,
    bool overrideStatusList = false,
    String? statusListJwtOverride,
  }) {
    final clock = _FixedClock(_now);
    final issuerVerifier = IssuerJwtVerifier(
      jwsVerifier: jwsVerifier,
      clock: clock,
    );
    final verifier = PresentationVerifier(
      clock: clock,
      proofVerifier: PresentationProofVerifier(
        issuerJwtVerifier: issuerVerifier,
        keyBindingJwtVerifier: KeyBindingJwtVerifier(
          jwsVerifier: jwsVerifier,
        ),
      ),
      statusListVerifier: StatusListVerifier(
        jwsVerifier: jwsVerifier,
        clock: clock,
      ),
    );
    return verifier.verify(
      compactPresentation: compactPresentation ?? this.compactPresentation,
      trustedIssuerKeys: trustedIssuerKeys ?? [_publicJwk],
      expectedIssuer: expectedIssuer,
      expectedAudience: expectedAudience,
      compactStatusListJwt:
          overrideStatusList ? statusListJwtOverride : statusListJwt,
      statusListRetrievedAt: statusListRetrievedAt,
      trustedStatusListKeys: trustedStatusListKeys,
    );
  }
}

String _makeStatusListJwt({required bool revoked}) {
  final compressed = ZLibEncoder().convert([revoked ? 1 : 0]);
  return _compactJwt(
    header: {'alg': 'ES256', 'kid': _keyId, 'typ': 'statuslist+jwt'},
    claims: {
      'iss': _issuer,
      'sub': _statusListUri,
      'iat':
          _now.subtract(const Duration(minutes: 10)).millisecondsSinceEpoch ~/
              1000,
      'ttl': 86400,
      'status_list': {
        'bits': 1,
        'lst': _encodeBase64Url(compressed),
      },
    },
  );
}

String _compactJwt({
  required Map<String, Object?> header,
  required Map<String, Object?> claims,
}) =>
    '${_encodeBase64Url(utf8.encode(jsonEncode(header)))}.'
    '${_encodeBase64Url(utf8.encode(jsonEncode(claims)))}.'
    '${_encodeBase64Url(_signature)}';

String _sdHash(String compactSdJwt) => _encodeBase64Url(
      sha256.convert(ascii.encode(compactSdJwt)).bytes,
    );

String _encodeBase64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

Map<String, Object?> _exportPublicJwk(JsonWebKey key) {
  final jwk = Map<String, Object?>.from(key.toJson())
    ..remove('d')
    ..remove('key_ops');
  jwk['x'] = (jwk['x']! as String).replaceAll('=', '');
  jwk['y'] = (jwk['y']! as String).replaceAll('=', '');
  return jwk;
}

class _FakeJwsVerifier implements JwsVerifier {
  _FakeJwsVerifier({this.failAtCall});

  final int? failAtCall;
  var callCount = 0;

  @override
  Future<bool> verify({
    required Uint8List signingInput,
    required Uint8List signature,
    required String algorithm,
    required Map<String, Object?> publicKeyJwk,
  }) async {
    callCount++;
    return callCount != failAtCall;
  }
}

class _IssuerAndStatusAcceptingHolderVerifier implements JwsVerifier {
  var callCount = 0;
  final _holderJwsVerifier = const JoseEs256JwsVerifier();

  @override
  Future<bool> verify({
    required Uint8List signingInput,
    required Uint8List signature,
    required String algorithm,
    required Map<String, Object?> publicKeyJwk,
  }) async {
    callCount++;
    if (callCount == 2) {
      return _holderJwsVerifier.verify(
        signingInput: signingInput,
        signature: signature,
        algorithm: algorithm,
        publicKeyJwk: publicKeyJwk,
      );
    }
    return true;
  }
}

class _FakeHolderSigner implements HolderKeySigner {
  @override
  String get algorithm => 'ES256';

  @override
  Map<String, Object?> get publicKeyJwk => _publicJwk;

  @override
  Future<Uint8List> sign(Uint8List signingInput) async => _signature;
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
