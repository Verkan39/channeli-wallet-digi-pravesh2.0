import 'dart:convert';
import 'dart:typed_data';

/// Encoding rules between what the Android Keystore returns and what JOSE
/// needs. Each coordinate and signature half is always exactly 32 bytes;
/// anything else is rejected, never silently fixed up, except for the one
/// known harmless case handled by [toFixed32Bytes].
///
/// The backend (`issuer/jose.py`) and `credential_core` insist on 32-byte
/// coordinates, so getting this wrong would make about 1 key in 128 fail.

/// DER SubjectPublicKeyInfo header of an uncompressed P-256 public key,
/// followed by the 0x04 "uncompressed point" marker:
/// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING { 04 ‖ X ‖ Y } }.
const List<int> _p256SpkiHeader = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, //
  0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00, 0x04,
];

/// Total size of a P-256 SubjectPublicKeyInfo: header + X + Y.
const int p256SpkiLength = 91;

// P-256 domain parameters (FIPS 186-4, D.1.2.3).
final BigInt _p = BigInt.parse(
  'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  radix: 16,
);
final BigInt _b = BigInt.parse(
  '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
  radix: 16,
);
final BigInt _n = BigInt.parse(
  'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  radix: 16,
);

/// Thrown when Keystore output is not in the expected shape.
class KeyEncodingException implements Exception {
  const KeyEncodingException(this.message);
  final String message;

  @override
  String toString() => 'KeyEncodingException: $message';
}

/// Turns the Keystore's X.509 public key into a public P-256 JWK.
///
/// Reads X and Y straight from the fixed positions of the `04 ‖ X ‖ Y` point,
/// where each is always 32 bytes, after checking the exact length and header,
/// and that the point is on the curve.
Map<String, Object?> p256JwkFromSpki(Uint8List spki) {
  if (spki.length != p256SpkiLength) {
    throw KeyEncodingException(
      'A P-256 public key is $p256SpkiLength bytes, got ${spki.length}.',
    );
  }
  for (var i = 0; i < _p256SpkiHeader.length; i++) {
    if (spki[i] != _p256SpkiHeader[i]) {
      throw const KeyEncodingException('Not an uncompressed P-256 public key.');
    }
  }
  final x = spki.sublist(27, 59);
  final y = spki.sublist(59, 91);
  if (!_isOnCurve(_toBigInt(x), _toBigInt(y))) {
    throw const KeyEncodingException('The point is not on the P-256 curve.');
  }
  return {'kty': 'EC', 'crv': 'P-256', 'x': b64Url(x), 'y': b64Url(y)};
}

/// Makes a big-endian unsigned integer exactly 32 bytes long.
///
/// Drops extra leading zero bytes (Java's `BigInteger.toByteArray()` adds one
/// when the top bit is set) and left-pads short values with zeros (the
/// encoding loses leading zero bytes, about 1 time in 256). A value that
/// really needs more than 32 bytes is an error.
Uint8List toFixed32Bytes(List<int> bytes) {
  var start = 0;
  while (bytes.length - start > 32 && bytes[start] == 0) {
    start++;
  }
  final length = bytes.length - start;
  if (length > 32) {
    throw KeyEncodingException('Value is $length bytes, more than 32.');
  }
  final out = Uint8List(32);
  out.setRange(32 - length, 32, bytes, start);
  return out;
}

/// Converts an ASN.1 DER ECDSA signature (what Android returns) to the
/// 64-byte `R ‖ S` form JWS uses; the same rule as the backend's `der_to_raw`.
///
/// Strict DER: `SEQUENCE { INTEGER r, INTEGER s }` with minimal, positive
/// integers, 0 < r, s < n, and no trailing bytes.
Uint8List derSignatureToRaw(Uint8List der) {
  final reader = _DerReader(der);
  final body = reader.read(0x30);
  if (!reader.done) {
    throw const KeyEncodingException('Trailing bytes after the signature.');
  }
  final inner = _DerReader(body);
  final r = _positiveInteger(inner.read(0x02));
  final s = _positiveInteger(inner.read(0x02));
  if (!inner.done) {
    throw const KeyEncodingException('Extra fields in the signature.');
  }
  final out = Uint8List(64)
    ..setRange(0, 32, toFixed32Bytes(r))
    ..setRange(32, 64, toFixed32Bytes(s));
  return out;
}

/// Unpadded Base64URL, as JOSE uses.
String b64Url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _positiveInteger(Uint8List value) {
  if (value.isEmpty) {
    throw const KeyEncodingException('Empty integer in the signature.');
  }
  if (value[0] & 0x80 != 0) {
    throw const KeyEncodingException('Negative integer in the signature.');
  }
  if (value.length > 1 && value[0] == 0 && value[1] & 0x80 == 0) {
    throw const KeyEncodingException('Integer not minimally encoded.');
  }
  final n = _toBigInt(value);
  if (n == BigInt.zero || n >= _n) {
    throw const KeyEncodingException('Signature value out of range.');
  }
  return value;
}

bool _isOnCurve(BigInt x, BigInt y) {
  if (x >= _p || y >= _p) return false;
  // y² = x³ − 3x + b (mod p)
  final left = (y * y) % _p;
  final right = (x * x * x - BigInt.from(3) * x + _b) % _p;
  return left == right;
}

BigInt _toBigInt(List<int> bytes) {
  var result = BigInt.zero;
  for (final byte in bytes) {
    result = (result << 8) | BigInt.from(byte);
  }
  return result;
}

/// Reads definite-length DER TLVs. ECDSA signatures are at most 72 bytes, so
/// only the short length form (and one-byte long form) can be valid.
class _DerReader {
  _DerReader(this._bytes);
  final Uint8List _bytes;
  int _offset = 0;

  bool get done => _offset == _bytes.length;

  Uint8List read(int tag) {
    if (_offset + 2 > _bytes.length || _bytes[_offset] != tag) {
      throw KeyEncodingException(
        'Expected DER tag 0x${tag.toRadixString(16)}.',
      );
    }
    var length = _bytes[_offset + 1];
    var headerLength = 2;
    if (length == 0x81) {
      if (_offset + 3 > _bytes.length) {
        throw const KeyEncodingException('Truncated DER length.');
      }
      length = _bytes[_offset + 2];
      headerLength = 3;
      if (length < 0x80) {
        throw const KeyEncodingException('DER length not minimal.');
      }
    } else if (length > 0x80) {
      throw const KeyEncodingException('DER length too long for a signature.');
    } else if (length == 0x80) {
      throw const KeyEncodingException('Indefinite DER length.');
    }
    final start = _offset + headerLength;
    final end = start + length;
    if (end > _bytes.length) {
      throw const KeyEncodingException('Truncated DER value.');
    }
    _offset = end;
    return Uint8List.sublistView(_bytes, start, end);
  }
}
