import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

// RFC 7515 Appendix A.3 P-256 key. Test-only; never use for real credentials.
const _privateJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
  'kid': 'fixed-test-key',
  'alg': 'ES256',
};

const _publicJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  'kid': 'fixed-test-key',
  'alg': 'ES256',
  'use': 'sig',
  'key_ops': ['verify'],
};
const _holderPublicJwk = <String, Object?>{
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
};

const _issuer = 'https://issuer.example';
const _statusListUri = 'https://issuer.example/status/1';
const _audience = 'digipravesh://verifier';
final _now = DateTime.utc(2026, 12, 19, 12);

void main() {
  test('fixed-key signed presentation verifies through the public API',
      () async {
    final fixture = await _FixedKeyFixture.create();

    final outcome = await fixture.verifier.verify(
      compactPresentation: fixture.compactPresentation,
      trustedIssuerKeys: const [_publicJwk],
      expectedIssuer: _issuer,
      expectedAudience: _audience,
      compactStatusListJwt: fixture.statusListJwt,
      statusListRetrievedAt: _now.subtract(const Duration(minutes: 1)),
    );

    expect(outcome.isValid, isTrue);
  });

  test('detects tampering with the signed holder proof', () async {
    final fixture = await _FixedKeyFixture.create();
    final parts = fixture.compactPresentation.split('~');
    final jwtParts = parts.last.split('.');
    final signature = jwtParts[2];
    jwtParts[2] = '${signature[0] == 'A' ? 'B' : 'A'}${signature.substring(1)}';
    parts[parts.length - 1] = jwtParts.join('.');

    final outcome = await fixture.verifier.verify(
      compactPresentation: parts.join('~'),
      trustedIssuerKeys: const [_publicJwk],
      expectedIssuer: _issuer,
      expectedAudience: _audience,
      compactStatusListJwt: fixture.statusListJwt,
      statusListRetrievedAt: _now.subtract(const Duration(minutes: 1)),
    );

    expect(outcome.failure, VerificationFailure.invalidKeyBindingProof);
  });
}

class _FixedKeyFixture {
  _FixedKeyFixture({
    required this.verifier,
    required this.compactPresentation,
    required this.statusListJwt,
  });

  final PresentationVerifier verifier;
  final String compactPresentation;
  final String statusListJwt;

  static Future<_FixedKeyFixture> create() async {
    final privateKey = JsonWebKey.fromJson(
      Map<String, dynamic>.from(_privateJwk),
    );
    final disclosure = const SdJwtDisclosureCodec().encode(
      const Disclosure(
        salt: 'fixed-disclosure-salt',
        claimName: 'role',
        claimValue: 'Student',
      ),
    );
    final envelope = CredentialEnvelope(
      issuer: _issuer,
      jti: 'fixed-test-credential',
      issuedAt: _now.subtract(const Duration(days: 1)),
      expiresAt: _now.add(const Duration(days: 1)),
      holderKeyJwk: _holderPublicJwk,
      statusListUri: _statusListUri,
      statusListIndex: 0,
      disclosureDigests: [disclosure.digest],
      keyId: 'fixed-test-key',
    );
    final issuerJwt = _signJwt(
      privateKey: privateKey,
      payload: envelope.toJson(),
      extraProtectedHeaders: const {'kid': 'fixed-test-key'},
    );
    final keyBindingJwt = await KeyBindingJwtBuilder(
      signer: _FixedHolderSigner(privateKey),
      clock: _FixedClock(_now),
    ).build(
      issuerSignedJwt: issuerJwt,
      selectedDisclosures: [disclosure],
      audience: _audience,
    );
    final compactPresentation = Presentation.fromSelectedDisclosures(
      issuerSignedJwt: issuerJwt,
      selectedDisclosures: [disclosure],
      keyBindingJwt: keyBindingJwt,
    ).toCompactSerialization();

    final compressedStatusBits = ZLibEncoder().convert([0]);
    final statusListJwt = _signJwt(
      privateKey: privateKey,
      extraProtectedHeaders: const {
        'kid': 'fixed-test-key',
        'typ': 'statuslist+jwt',
      },
      payload: {
        'iss': _issuer,
        'sub': _statusListUri,
        'iat':
            _now.subtract(const Duration(minutes: 10)).millisecondsSinceEpoch ~/
                1000,
        'exp': _now.add(const Duration(days: 1)).millisecondsSinceEpoch ~/ 1000,
        'ttl': 86400,
        'status_list': {
          'bits': 1,
          'lst': _encodeBase64Url(compressedStatusBits),
        },
      },
    );
    final clock = _FixedClock(_now);

    return _FixedKeyFixture(
      compactPresentation: compactPresentation,
      statusListJwt: statusListJwt,
      verifier: PresentationVerifier(clock: clock),
    );
  }
}

String _signJwt({
  required JsonWebKey privateKey,
  required Map<String, Object?> payload,
  required Map<String, Object?> extraProtectedHeaders,
}) {
  final builder = JsonWebSignatureBuilder()..jsonContent = payload;
  for (final entry in extraProtectedHeaders.entries) {
    builder.setProtectedHeader(entry.key, entry.value);
  }
  builder.addRecipient(privateKey, algorithm: 'ES256');
  return builder.build().toCompactSerialization();
}

String _encodeBase64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

class _FixedHolderSigner implements HolderKeySigner {
  const _FixedHolderSigner(this.privateKey);

  final JsonWebKey privateKey;

  @override
  String get algorithm => 'ES256';

  @override
  Map<String, Object?> get publicKeyJwk => _publicJwk;

  @override
  Future<Uint8List> sign(Uint8List signingInput) async => Uint8List.fromList(
        privateKey.sign(signingInput, algorithm: 'ES256'),
      );
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}
