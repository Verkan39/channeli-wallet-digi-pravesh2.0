import 'dart:convert';
import 'dart:typed_data';

import '../models/credential_envelope.dart';
import '../models/verification_outcome.dart';
import '../services/clock.dart';
import '../services/jws_crypto.dart';

/// The credential validity check: `notYetValid` if issued more than
/// [allowedFutureSkew] in the future, `expired` at or after `exp`, else null.
VerificationFailure? validityFailure(
  CredentialEnvelope envelope, {
  required DateTime now,
  Duration allowedFutureSkew = const Duration(seconds: 30),
}) {
  final utcNow = now.toUtc();
  if (envelope.issuedAt.isAfter(utcNow.add(allowedFutureSkew))) {
    return VerificationFailure.notYetValid;
  }
  if (!envelope.expiresAt.isAfter(utcNow)) return VerificationFailure.expired;
  return null;
}

/// A compact JWT whose ES256 signature has been verified against a trusted key.
class VerifiedIssuerJwt {
  VerifiedIssuerJwt({
    required this.keyId,
    required this.envelope,
    required Map<String, Object?> protectedHeader,
    required Map<String, Object?> claims,
  })  : protectedHeader = Map.unmodifiable(protectedHeader),
        claims = Map.unmodifiable(claims);

  final String keyId;
  final CredentialEnvelope envelope;
  final Map<String, Object?> protectedHeader;
  final Map<String, Object?> claims;
}

/// Result of verifying an issuer JWT's signature and credential claims.
class IssuerJwtVerificationResult {
  const IssuerJwtVerificationResult._({
    required this.outcome,
    this.verifiedJwt,
  });

  factory IssuerJwtVerificationResult.valid(VerifiedIssuerJwt jwt) =>
      IssuerJwtVerificationResult._(
        outcome: const VerificationOutcome.valid(),
        verifiedJwt: jwt,
      );

  factory IssuerJwtVerificationResult.invalid(VerificationFailure failure) =>
      IssuerJwtVerificationResult._(
        outcome: VerificationOutcome.invalid(failure),
      );

  final VerificationOutcome outcome;
  final VerifiedIssuerJwt? verifiedJwt;

  bool get isValid => outcome.isValid;
}

/// Verifies issuer-signed compact JWTs using only keys supplied by the caller.
///
/// Keys are selected by the JWT protected header's `kid`; this class does not
/// fetch JWKS or trust a key embedded in the JWT.
class IssuerJwtVerifier {
  const IssuerJwtVerifier({
    this.jwsVerifier = const JoseEs256JwsVerifier(),
    this.clock = const SystemClock(),
    this.allowedFutureSkew = const Duration(seconds: 30),
  });

  final JwsVerifier jwsVerifier;
  final Clock clock;

  /// How far in the future a credential's `iat` may be, so a verifier whose
  /// clock runs slightly behind the issuer's still accepts a fresh credential.
  final Duration allowedFutureSkew;

  /// Verifies the signature and envelope.
  ///
  /// With [checkValidityPeriod] false, `iat`/`exp` are left to the caller:
  /// presentation verification checks expiry later, in the order the
  /// assignment specifies (after the holder proof and its freshness).
  Future<IssuerJwtVerificationResult> verify({
    required String compactJwt,
    required Iterable<Map<String, Object?>> trustedKeys,
    required String expectedIssuer,
    bool checkValidityPeriod = true,
  }) async {
    late final _ParsedJwt parsed;
    try {
      parsed = _parseCompactJwt(compactJwt);
    } on FormatException {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }

    final algorithm = parsed.protectedHeader['alg'];
    if (algorithm != 'ES256') {
      return IssuerJwtVerificationResult.invalid(
        VerificationFailure.unsupportedAlgorithm,
      );
    }
    if (parsed.protectedHeader['typ'] != credentialJwtType) {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }
    final keyId = parsed.protectedHeader['kid'];
    if (keyId is! String || keyId.isEmpty) {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }

    final matches = trustedKeys.where((key) => key['kid'] == keyId).toList();
    if (matches.isEmpty) {
      return IssuerJwtVerificationResult.invalid(
          VerificationFailure.unknownKey);
    }
    if (matches.length != 1) {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }
    final publicJwk = matches.single;
    if (!_isUsableEs256PublicJwk(publicJwk, keyId)) {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }

    final isSignatureValid = await jwsVerifier.verify(
      signingInput: parsed.signingInput,
      signature: parsed.signature,
      algorithm: 'ES256',
      publicKeyJwk: publicJwk,
    );
    if (!isSignatureValid) {
      return IssuerJwtVerificationResult.invalid(
        VerificationFailure.invalidSignature,
      );
    }

    if (expectedIssuer.isEmpty) {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }
    if (parsed.claims['_sd_alg'] != 'sha-256') {
      return IssuerJwtVerificationResult.invalid(
        VerificationFailure.unsupportedAlgorithm,
      );
    }

    late final CredentialEnvelope envelope;
    try {
      envelope = CredentialEnvelope.fromJson(
        parsed.claims,
        keyId: keyId,
        signingAlgorithm: 'ES256',
      );
    } on FormatException {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    } on ArgumentError {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }

    if (envelope.issuer != expectedIssuer) {
      return IssuerJwtVerificationResult.invalid(
        VerificationFailure.unknownIssuer,
      );
    }
    if (envelope.disclosureAlgorithm != 'sha-256') {
      return IssuerJwtVerificationResult.invalid(
        VerificationFailure.unsupportedAlgorithm,
      );
    }
    if (!_hasWellFormedEnvelopeValues(envelope)) {
      return IssuerJwtVerificationResult.invalid(VerificationFailure.malformed);
    }

    if (checkValidityPeriod) {
      final failure = validityFailure(
        envelope,
        now: clock.now(),
        allowedFutureSkew: allowedFutureSkew,
      );
      if (failure != null) return IssuerJwtVerificationResult.invalid(failure);
    }

    return IssuerJwtVerificationResult.valid(
      VerifiedIssuerJwt(
        keyId: keyId,
        envelope: envelope,
        protectedHeader: parsed.protectedHeader,
        claims: parsed.claims,
      ),
    );
  }
}

class _ParsedJwt {
  const _ParsedJwt({
    required this.protectedHeader,
    required this.claims,
    required this.signingInput,
    required this.signature,
  });

  final Map<String, Object?> protectedHeader;
  final Map<String, Object?> claims;
  final Uint8List signingInput;
  final Uint8List signature;
}

_ParsedJwt _parseCompactJwt(String compactJwt) {
  final parts = compactJwt.split('.');
  if (parts.length != 3 || parts.any((part) => part.isEmpty)) {
    throw const FormatException('JWT must have three non-empty compact parts.');
  }
  final headerJson = _decodeJsonObject(parts[0], 'protected header');
  final claimsJson = _decodeJsonObject(parts[1], 'JWT payload');
  final signature = _decodeBase64Url(parts[2], 'signature');
  if (signature.length != 64) {
    throw const FormatException('An ES256 signature must be 64 bytes.');
  }
  return _ParsedJwt(
    protectedHeader: headerJson,
    claims: claimsJson,
    signingInput: Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}')),
    signature: Uint8List.fromList(signature),
  );
}

Map<String, Object?> _decodeJsonObject(String encoded, String field) {
  final decoded = jsonDecode(utf8.decode(_decodeBase64Url(encoded, field)));
  if (decoded is! Map) {
    throw FormatException('JWT $field must be a JSON object.');
  }
  final result = <String, Object?>{};
  for (final entry in decoded.entries) {
    if (entry.key is! String) {
      throw FormatException('JWT $field keys must be strings.');
    }
    result[entry.key as String] = entry.value;
  }
  return result;
}

List<int> _decodeBase64Url(String encoded, String field) {
  if (encoded.isEmpty || !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(encoded)) {
    throw FormatException('JWT $field is not unpadded Base64URL.');
  }
  final standard = encoded.replaceAll('-', '+').replaceAll('_', '/');
  if (standard.length % 4 == 1) {
    throw FormatException('JWT $field has an invalid Base64URL length.');
  }
  final padded = standard.padRight((standard.length + 3) ~/ 4 * 4, '=');
  final bytes = base64.decode(padded);
  if (base64Url.encode(bytes).replaceAll('=', '') != encoded) {
    throw FormatException('JWT $field is not canonical Base64URL.');
  }
  return bytes;
}

bool _isUsableEs256PublicJwk(Map<String, Object?> jwk, String keyId) {
  if (jwk['kid'] != keyId ||
      jwk['kty'] != 'EC' ||
      jwk['crv'] != 'P-256' ||
      jwk.containsKey('d') ||
      (jwk['alg'] != null && jwk['alg'] != 'ES256') ||
      (jwk['use'] != null && jwk['use'] != 'sig')) {
    return false;
  }
  final keyOps = jwk['key_ops'];
  if (keyOps != null && (keyOps is! List || !keyOps.contains('verify'))) {
    return false;
  }
  try {
    return _decodeBase64Url(jwk['x'] as String, 'JWK x').length == 32 &&
        _decodeBase64Url(jwk['y'] as String, 'JWK y').length == 32;
  } catch (_) {
    return false;
  }
}

bool _hasWellFormedEnvelopeValues(CredentialEnvelope envelope) {
  final holderKey = envelope.holderKeyJwk;
  if (holderKey['kty'] != 'EC' ||
      holderKey['crv'] != 'P-256' ||
      holderKey.containsKey('d')) {
    return false;
  }
  try {
    if (_decodeBase64Url(holderKey['x'] as String, 'cnf.jwk.x').length != 32 ||
        _decodeBase64Url(holderKey['y'] as String, 'cnf.jwk.y').length != 32) {
      return false;
    }
  } catch (_) {
    return false;
  }

  final statusUri = Uri.tryParse(envelope.statusListUri);
  if (statusUri == null || !statusUri.hasScheme || !statusUri.hasAuthority) {
    return false;
  }

  final digestSet = envelope.disclosureDigests.toSet();
  if (digestSet.length != envelope.disclosureDigests.length) return false;
  try {
    return envelope.disclosureDigests.every(
      (digest) => _decodeBase64Url(digest, '_sd digest').length == 32,
    );
  } catch (_) {
    return false;
  }
}
