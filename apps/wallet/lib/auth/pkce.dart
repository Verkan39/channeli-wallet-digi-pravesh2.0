import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';

import '../keys/key_encoding.dart';

/// PKCE (RFC 7636, S256) between this app and the issuer backend.
class Pkce {
  Pkce._(this.verifier)
    : challenge = b64Url(sha256.convert(ascii.encode(verifier)).bytes);

  /// For tests against the RFC 7636 example.
  @visibleForTesting
  factory Pkce.fromVerifier(String verifier) => Pkce._(verifier);

  /// 32 random bytes: a 43-character verifier, the RFC's recommended size.
  factory Pkce.generate([Random? random]) => Pkce._(randomToken(32, random));

  final String verifier;
  final String challenge;
}

/// Unpadded Base64URL of [bytes] cryptographically random bytes.
String randomToken(int bytes, [Random? random]) {
  final source = random ?? Random.secure();
  return b64Url(List.generate(bytes, (_) => source.nextInt(256)));
}
