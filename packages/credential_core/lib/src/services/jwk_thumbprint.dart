import 'dart:convert';

import 'package:crypto/crypto.dart';

/// Computes the RFC 7638 JWK SHA-256 thumbprint of a public P-256 EC key.
///
/// The thumbprint hashes only the required public members, serialized in
/// lexicographic order without whitespace:
/// `{"crv":"P-256","kty":"EC","x":"...","y":"..."}`. Other members such as
/// `kid`, `alg`, or `use` do not affect the result.
///
/// The result is unpadded Base64URL. It identifies issuer signing keys (`kid`)
/// and holder device keys, and lets two JWKs be compared by key material.
///
/// Throws [ArgumentError] for keys other than EC P-256, for missing or
/// malformed coordinates, and for JWKs that contain private key material
/// (`d`), so private keys are never handled by accident.
String jwkThumbprint(Map<String, Object?> jwk) {
  if (jwk.containsKey('d')) {
    throw ArgumentError.value(
      '<redacted>',
      'jwk',
      'Must be a public JWK; private key material is not accepted.',
    );
  }
  if (jwk['kty'] != 'EC' || jwk['crv'] != 'P-256') {
    throw ArgumentError.value(
      '${jwk['kty']}/${jwk['crv']}',
      'jwk',
      'Only EC P-256 keys are supported.',
    );
  }
  final x = _coordinate(jwk, 'x');
  final y = _coordinate(jwk, 'y');

  // Members in lexicographic order, as RFC 7638 section 3.2 requires.
  final canonical = '{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}';
  final digest = sha256.convert(utf8.encode(canonical)).bytes;
  return base64Url.encode(digest).replaceAll('=', '');
}

String _coordinate(Map<String, Object?> jwk, String name) {
  final value = jwk[name];
  if (value is! String || !_isCanonicalBase64UrlOfLength(value, 32)) {
    throw ArgumentError.value(
      value,
      'jwk.$name',
      'Must be an unpadded Base64URL encoding of exactly 32 bytes.',
    );
  }
  return value;
}

bool _isCanonicalBase64UrlOfLength(String value, int byteLength) {
  if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value) || value.length % 4 == 1) {
    return false;
  }
  try {
    final padded = value.padRight((value.length + 3) ~/ 4 * 4, '=');
    final bytes = base64Url.decode(padded);
    return bytes.length == byteLength &&
        base64Url.encode(bytes).replaceAll('=', '') == value;
  } on FormatException {
    return false;
  }
}
