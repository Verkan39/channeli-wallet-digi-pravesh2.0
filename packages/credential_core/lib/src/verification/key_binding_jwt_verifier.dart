import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../models/presentation.dart';
import '../models/verification_outcome.dart';
import '../services/jws_crypto.dart';

/// A Key Binding JWT whose signature and `sd_hash` have been verified.
class VerifiedKeyBindingJwt {
  VerifiedKeyBindingJwt({required Map<String, Object?> claims})
      : claims = Map.unmodifiable(claims);

  final Map<String, Object?> claims;
}

/// Result of verifying a Key Binding JWT and its binding to the presentation.
class KeyBindingJwtVerificationResult {
  const KeyBindingJwtVerificationResult._({
    required this.outcome,
    this.verifiedJwt,
  });

  factory KeyBindingJwtVerificationResult.valid(VerifiedKeyBindingJwt jwt) =>
      KeyBindingJwtVerificationResult._(
        outcome: const VerificationOutcome.valid(),
        verifiedJwt: jwt,
      );

  factory KeyBindingJwtVerificationResult.invalid(
    VerificationFailure failure,
  ) =>
      KeyBindingJwtVerificationResult._(
        outcome: VerificationOutcome.invalid(failure),
      );

  final VerificationOutcome outcome;
  final VerifiedKeyBindingJwt? verifiedJwt;

  bool get isValid => outcome.isValid;
}

/// Verifies the holder's Key Binding JWT with the issuer-verified holder key.
class KeyBindingJwtVerifier {
  const KeyBindingJwtVerifier({
    this.jwsVerifier = const JoseEs256JwsVerifier(),
  });

  final JwsVerifier jwsVerifier;

  Future<KeyBindingJwtVerificationResult> verify({
    required Presentation presentation,
    required Map<String, Object?> holderPublicJwk,
  }) async {
    late final _ParsedKeyBindingJwt parsed;
    try {
      parsed = _parseKeyBindingJwt(presentation.keyBindingJwt);
    } on FormatException {
      return KeyBindingJwtVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    }

    if (parsed.protectedHeader['alg'] != 'ES256') {
      return KeyBindingJwtVerificationResult.invalid(
        VerificationFailure.unsupportedAlgorithm,
      );
    }
    if (parsed.protectedHeader['typ'] != 'kb+jwt' ||
        !_isUsableHolderPublicJwk(holderPublicJwk)) {
      return KeyBindingJwtVerificationResult.invalid(
        VerificationFailure.malformed,
      );
    }

    late final bool signatureValid;
    try {
      signatureValid = await jwsVerifier.verify(
        signingInput: parsed.signingInput,
        signature: parsed.signature,
        algorithm: 'ES256',
        publicKeyJwk: holderPublicJwk,
      );
    } catch (_) {
      return KeyBindingJwtVerificationResult.invalid(
        VerificationFailure.invalidKeyBindingProof,
      );
    }
    if (!signatureValid) {
      return KeyBindingJwtVerificationResult.invalid(
        VerificationFailure.invalidKeyBindingProof,
      );
    }

    final suppliedSdHash = parsed.claims['sd_hash'];
    if (suppliedSdHash is! String ||
        suppliedSdHash != _calculateSdHash(presentation)) {
      return KeyBindingJwtVerificationResult.invalid(
        VerificationFailure.invalidKeyBindingProof,
      );
    }

    return KeyBindingJwtVerificationResult.valid(
      VerifiedKeyBindingJwt(claims: parsed.claims),
    );
  }
}

class _ParsedKeyBindingJwt {
  const _ParsedKeyBindingJwt({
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

_ParsedKeyBindingJwt _parseKeyBindingJwt(String compactJwt) {
  final parts = compactJwt.split('.');
  if (parts.length != 3) {
    throw const FormatException('Key Binding JWT must have three parts.');
  }
  final header = _decodeJsonObject(parts[0], 'protected header');
  final claims = _decodeJsonObject(parts[1], 'JWT payload');
  final signature = _decodeBase64Url(parts[2], 'signature');
  if (signature.length != 64) {
    throw const FormatException('An ES256 signature must be 64 bytes.');
  }
  return _ParsedKeyBindingJwt(
    protectedHeader: header,
    claims: claims,
    signingInput: Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}')),
    signature: Uint8List.fromList(signature),
  );
}

Map<String, Object?> _decodeJsonObject(String encoded, String field) {
  final decoded = jsonDecode(utf8.decode(_decodeBase64Url(encoded, field)));
  if (decoded is! Map) {
    throw FormatException('Key Binding JWT $field must be a JSON object.');
  }
  final result = <String, Object?>{};
  for (final entry in decoded.entries) {
    if (entry.key is! String) {
      throw FormatException('Key Binding JWT $field keys must be strings.');
    }
    result[entry.key as String] = entry.value;
  }
  return result;
}

List<int> _decodeBase64Url(String encoded, String field) {
  if (encoded.isEmpty || !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(encoded)) {
    throw FormatException('$field is not unpadded Base64URL.');
  }
  final standard = encoded.replaceAll('-', '+').replaceAll('_', '/');
  if (standard.length % 4 == 1) {
    throw FormatException('$field has an invalid Base64URL length.');
  }
  final padded = standard.padRight((standard.length + 3) ~/ 4 * 4, '=');
  final bytes = base64.decode(padded);
  if (base64Url.encode(bytes).replaceAll('=', '') != encoded) {
    throw FormatException('$field is not canonical Base64URL.');
  }
  return bytes;
}

bool _isUsableHolderPublicJwk(Map<String, Object?> jwk) {
  if (jwk['kty'] != 'EC' ||
      jwk['crv'] != 'P-256' ||
      jwk.containsKey('d')) {
    return false;
  }
  try {
    return _decodeBase64Url(jwk['x'] as String, 'cnf.jwk.x').length == 32 &&
        _decodeBase64Url(jwk['y'] as String, 'cnf.jwk.y').length == 32;
  } catch (_) {
    return false;
  }
}

String _calculateSdHash(Presentation presentation) {
  final sdJwt = presentation.encodedDisclosures.isEmpty
      ? '${presentation.issuerSignedJwt}~'
      : '${presentation.issuerSignedJwt}~'
          '${presentation.encodedDisclosures.join('~')}~';
  final digest = sha256.convert(ascii.encode(sdJwt)).bytes;
  return base64Url.encode(digest).replaceAll('=', '');
}
