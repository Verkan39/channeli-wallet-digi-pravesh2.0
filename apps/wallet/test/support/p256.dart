import 'dart:convert';
import 'dart:typed_data';

import 'package:jose/jose.dart';

/// A real P-256 key made with `jose`, plus helpers that build exactly what the
/// Android Keystore would return for it (X.509 public key, DER signatures).
class TestP256Key {
  TestP256Key() : _key = JsonWebKey.generate('ES256');
  final JsonWebKey _key;

  /// Raw coordinates, left-padded to 32 bytes (`jose` drops leading zeros).
  Uint8List get x => pad32(decodeB64Url(_key.toJson()['x'] as String));
  Uint8List get y => pad32(decodeB64Url(_key.toJson()['y'] as String));

  /// SubjectPublicKeyInfo DER, as `PublicKey.getEncoded()` returns.
  Uint8List get spki => Uint8List.fromList([...spkiHeader, ...x, ...y]);

  /// The public key as a JWK with 32-byte coordinates, as the wallet sends it.
  Map<String, Object?> get publicJwk => {
    'kty': 'EC',
    'crv': 'P-256',
    'x': base64Url.encode(x).replaceAll('=', ''),
    'y': base64Url.encode(y).replaceAll('=', ''),
  };

  /// A DER ECDSA signature over [data], as `Signature.sign()` returns.
  Uint8List signDer(List<int> data) {
    final raw = _key.sign(data, algorithm: 'ES256');
    final half = raw.length ~/ 2;
    return derSignature(
      toBigInt(raw.sublist(0, half)),
      toBigInt(raw.sublist(half)),
    );
  }
}

const List<int> spkiHeader = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, //
  0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00, 0x04,
];

/// DER `SEQUENCE { INTEGER r, INTEGER s }` with minimal positive integers.
Uint8List derSignature(BigInt r, BigInt s) {
  final body = [...derInteger(r), ...derInteger(s)];
  return Uint8List.fromList([0x30, body.length, ...body]);
}

List<int> derInteger(BigInt value) {
  var bytes = unsigned(value);
  if (bytes.isEmpty || bytes[0] & 0x80 != 0) bytes = [0, ...bytes];
  return [0x02, bytes.length, ...bytes];
}

List<int> unsigned(BigInt value) {
  final out = <int>[];
  var v = value;
  while (v > BigInt.zero) {
    out.insert(0, (v & BigInt.from(0xff)).toInt());
    v >>= 8;
  }
  return out;
}

BigInt toBigInt(List<int> bytes) =>
    bytes.fold(BigInt.zero, (acc, b) => (acc << 8) | BigInt.from(b));

Uint8List pad32(List<int> bytes) =>
    Uint8List(32)..setRange(32 - bytes.length, 32, bytes);

Uint8List decodeB64Url(String value) =>
    base64Url.decode(value.padRight((value.length + 3) ~/ 4 * 4, '='));
