import 'dart:convert';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';

void main() {
  test('builds and signs a Key Binding JWT for the selected SD-JWT', () async {
    final codec = SdJwtDisclosureCodec(randomSource: _SequenceRandomSource());
    final heldDisclosures = await codec.createAll(
      claims: const {'role': 'Student', 'branch': 'CSE'},
      credentialType: CredentialType.student,
    );
    final selectedDisclosures = DisclosureSelector.select(
      heldDisclosures: heldDisclosures,
      approvedClaimNames: const {'branch'},
    );
    final signer = _CapturingHolderSigner();
    final builder = KeyBindingJwtBuilder(
      signer: signer,
      clock: _FixedClock(DateTime.utc(2026, 12, 18, 10, 20, 30, 900)),
    );

    final keyBindingJwt = await builder.build(
      issuerSignedJwt: 'issuer.jwt.signature',
      selectedDisclosures: selectedDisclosures,
      audience: 'digipravesh://verifier',
    );
    final parts = keyBindingJwt.split('.');
    final header = _decodeJson(parts[0]);
    final payload = _decodeJson(parts[1]);
    final sdJwt = SdJwt(
      issuerSignedJwt: 'issuer.jwt.signature',
      disclosures: selectedDisclosures,
    );
    final expectedSdHash = base64Url
        .encode(
          sha256.convert(ascii.encode(sdJwt.toCompactSerialization())).bytes,
        )
        .replaceAll('=', '');

    expect(parts, hasLength(3));
    expect(header, {'typ': 'kb+jwt', 'alg': 'ES256'});
    expect(payload['sd_hash'], expectedSdHash);
    expect(payload['aud'], 'digipravesh://verifier');
    expect(
      payload['iat'],
      DateTime.utc(2026, 12, 18, 10, 20, 30).millisecondsSinceEpoch ~/ 1000,
    );
    expect(
      ascii.decode(signer.lastSigningInput!),
      '${parts[0]}.${parts[1]}',
    );
    expect(
      parts[2],
      base64Url.encode(_CapturingHolderSigner.signature).replaceAll('=', ''),
    );
  });

  test('rejects an empty audience without asking the signer to sign', () async {
    final signer = _CapturingHolderSigner();
    final builder = KeyBindingJwtBuilder(
      signer: signer,
      clock: _FixedClock(DateTime.utc(2026)),
    );

    await expectLater(
      builder.build(
        issuerSignedJwt: 'issuer.jwt.signature',
        selectedDisclosures: const [],
        audience: '',
      ),
      throwsArgumentError,
    );
    expect(signer.lastSigningInput, isNull);
  });
}

Map<String, Object?> _decodeJson(String encoded) {
  final decoded = jsonDecode(
    utf8.decode(base64Url.decode(base64Url.normalize(encoded))),
  );
  return (decoded as Map).cast<String, Object?>();
}

class _CapturingHolderSigner implements HolderKeySigner {
  static final signature = Uint8List.fromList(List<int>.generate(64, (i) => i));

  Uint8List? lastSigningInput;

  @override
  String get algorithm => 'ES256';

  @override
  Map<String, Object?> get publicKeyJwk => const {
        'kty': 'EC',
        'crv': 'P-256',
        'x': 'test-x',
        'y': 'test-y',
      };

  @override
  Future<Uint8List> sign(Uint8List signingInput) async {
    lastSigningInput = Uint8List.fromList(signingInput);
    return signature;
  }
}

class _FixedClock implements Clock {
  const _FixedClock(this.value);

  final DateTime value;

  @override
  DateTime now() => value;
}

class _SequenceRandomSource implements SecureRandomSource {
  var _sequence = 0;

  @override
  Future<Uint8List> nextBytes(int length) async {
    final start = _sequence++ * length;
    return Uint8List.fromList(
      List<int>.generate(length, (index) => (start + index) % 256),
    );
  }
}
