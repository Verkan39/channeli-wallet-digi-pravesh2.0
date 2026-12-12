import 'dart:typed_data';

/// Signs the JWS signing input with a key held by the implementing service.
///
/// Implementations must return the signature bytes in the format expected by
/// the declared JOSE [algorithm]. For ES256, JWS uses the 64-byte `R || S`
/// representation (not ASN.1 DER).
abstract interface class JwsSigner {
  String get algorithm;

  Future<Uint8List> sign(Uint8List signingInput);
}

/// A JWS signer whose key is identified by a `kid`, as issuer keys are in JWKS.
abstract interface class IssuerJwsSigner implements JwsSigner {
  String get keyId;
}

/// A JWS signer backed by the holder's non-exportable device key.
abstract interface class HolderKeySigner implements JwsSigner {
  /// Public P-256 JWK to place in the credential's `cnf.jwk` claim.
  Map<String, Object?> get publicKeyJwk;
}

/// Verifies JWS signing input using a trusted public JWK.
abstract interface class JwsVerifier {
  Future<bool> verify({
    required Uint8List signingInput,
    required Uint8List signature,
    required String algorithm,
    required Map<String, Object?> publicKeyJwk,
  });
}
