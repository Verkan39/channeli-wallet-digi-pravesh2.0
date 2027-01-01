import 'package:jose/jose.dart';

/// A fresh ES256 (P-256) key whose public coordinates are full length.
///
/// `JsonWebKey.generate` drops leading zero bytes, so about 1 key in 100 has
/// a 31-byte `x` or `y` (42 Base64URL characters instead of 43). RFC 7518
/// requires 32 bytes and `credential_core` rightly rejects such keys as
/// malformed, which made tests using random keys fail now and then. Tests
/// that need "some other valid key" use this instead.
JsonWebKey generateP256Key() {
  while (true) {
    final key = JsonWebKey.generate('ES256');
    final json = key.toJson();
    bool full(String c) => (json[c] as String).replaceAll('=', '').length == 43;
    if (full('x') && full('y')) return key;
  }
}
