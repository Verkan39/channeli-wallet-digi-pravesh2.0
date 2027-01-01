import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../models/verification_outcome.dart';
import '../services/clock.dart';
import '../services/jws_crypto.dart';

/// Validates a supplied signed Token Status List and checks one credential bit.
class StatusListVerifier {
  const StatusListVerifier({
    this.jwsVerifier = const JoseEs256JwsVerifier(),
    this.clock = const SystemClock(),
    this.maxOfflineAge = const Duration(hours: 24),
    this.maxTokenAge = const Duration(hours: 24),
    this.allowedFutureClockSkew = const Duration(seconds: 30),
    this.maxDecompressedBytes = defaultMaxDecompressedBytes,
  });

  /// 2 MiB, i.e. 16,777,216 one-bit slots: 16 times the issuer's list size.
  static const int defaultMaxDecompressedBytes = 2 * 1024 * 1024;

  final JwsVerifier jwsVerifier;
  final Clock clock;

  /// Maximum time since the verifier app received the cached list.
  final Duration maxOfflineAge;

  /// Maximum time since the issuer signed the list, measured from its `iat`.
  ///
  /// This bounds how old a list may be regardless of when it was downloaded,
  /// so an outdated list served by a stale cache or an attacker cannot hide
  /// later revocations. The issuer must therefore re-sign the list well within
  /// this period, even when no credential has been revoked.
  final Duration maxTokenAge;

  /// Tolerance for small clock differences in the Status List `iat`.
  final Duration allowedFutureClockSkew;

  /// Largest bitstring the verifier will inflate. Decompression stops as soon
  /// as this is exceeded, so a corrupted or hostile list (a "zip bomb") cannot
  /// exhaust the gate phone's memory; such a list is reported as malformed.
  final int maxDecompressedBytes;

  Future<VerificationOutcome> verify({
    required String? compactStatusListJwt,
    required DateTime? retrievedAt,
    required Iterable<Map<String, Object?>> trustedKeys,
    required String expectedIssuer,
    required String expectedStatusListUri,
    required int statusIndex,
  }) async {
    if (compactStatusListJwt == null ||
        compactStatusListJwt.isEmpty ||
        retrievedAt == null) {
      return const VerificationOutcome.invalid(
        VerificationFailure.statusUnavailable,
      );
    }

    late final _ParsedStatusListJwt parsed;
    try {
      parsed = _parseStatusListJwt(compactStatusListJwt);
    } on FormatException {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }

    final algorithm = parsed.header['alg'];
    if (algorithm != 'ES256') {
      return const VerificationOutcome.invalid(
        VerificationFailure.unsupportedAlgorithm,
      );
    }
    if (parsed.header['typ'] != 'statuslist+jwt') {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }
    final keyId = parsed.header['kid'];
    if (keyId is! String || keyId.isEmpty) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }
    final keyMatches = trustedKeys.where((key) => key['kid'] == keyId).toList();
    if (keyMatches.isEmpty) {
      return const VerificationOutcome.invalid(VerificationFailure.unknownKey);
    }
    if (keyMatches.length != 1 || !_isUsablePublicJwk(keyMatches.single)) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }

    late final bool signatureValid;
    try {
      signatureValid = await jwsVerifier.verify(
        signingInput: parsed.signingInput,
        signature: parsed.signature,
        algorithm: 'ES256',
        publicKeyJwk: keyMatches.single,
      );
    } catch (_) {
      return const VerificationOutcome.invalid(
        VerificationFailure.statusUnavailable,
      );
    }
    if (!signatureValid) {
      return const VerificationOutcome.invalid(
        VerificationFailure.invalidSignature,
      );
    }

    final claims = parsed.claims;
    final issuedAt = claims['iat'];
    final expiresAt = claims['exp'];
    final ttl = claims['ttl'];
    final statusList = claims['status_list'];
    if (claims['iss'] is! String) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }
    if (claims['iss'] != expectedIssuer) {
      return const VerificationOutcome.invalid(
        VerificationFailure.unknownIssuer,
      );
    }
    if (claims['sub'] is! String || claims['sub'] != expectedStatusListUri) {
      return const VerificationOutcome.invalid(
        VerificationFailure.statusUnavailable,
      );
    }
    if (issuedAt is! int ||
        (expiresAt != null && expiresAt is! int) ||
        ttl is! int ||
        ttl <= 0 ||
        statusList is! Map) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }

    final now = clock.now().toUtc();
    final nowSeconds = now.millisecondsSinceEpoch ~/ 1000;
    if (issuedAt > nowSeconds + allowedFutureClockSkew.inSeconds) {
      return const VerificationOutcome.invalid(
        VerificationFailure.staleStatusList,
      );
    }
    if (nowSeconds - issuedAt > maxTokenAge.inSeconds) {
      return const VerificationOutcome.invalid(
        VerificationFailure.staleStatusList,
      );
    }
    if (expiresAt is int && nowSeconds >= expiresAt) {
      return const VerificationOutcome.invalid(
        VerificationFailure.staleStatusList,
      );
    }
    final received = retrievedAt.toUtc();
    if (received.isAfter(now.add(allowedFutureClockSkew)) ||
        now.difference(received) > maxOfflineAge ||
        now.isAfter(
          received.add(
            Duration(
              seconds:
                  ttl < maxOfflineAge.inSeconds ? ttl : maxOfflineAge.inSeconds,
            ),
          ),
        )) {
      return const VerificationOutcome.invalid(
        VerificationFailure.staleStatusList,
      );
    }

    final bits = statusList['bits'];
    final encodedList = statusList['lst'];
    const supportedBitSizes = <int>{1, 2, 4, 8};
    if (bits is! int ||
        !supportedBitSizes.contains(bits) ||
        encodedList is! String ||
        statusIndex < 0) {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }

    late final int status;
    try {
      final compressed = _decodeBase64Url(encodedList, 'status_list.lst');
      final decompressed = _inflateWithLimit(compressed, maxDecompressedBytes);
      final availableIndexCount = decompressed.length * 8 ~/ bits;
      if (statusIndex >= availableIndexCount) {
        return const VerificationOutcome.invalid(
          VerificationFailure.statusUnavailable,
        );
      }
      final bitOffset = statusIndex * bits;
      final byteIndex = bitOffset ~/ 8;
      final withinByteOffset = bitOffset % 8;
      status =
          (decompressed[byteIndex] >> withinByteOffset) & ((1 << bits) - 1);
    } on FormatException {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    } on ArgumentError {
      return const VerificationOutcome.invalid(VerificationFailure.malformed);
    }

    if (status != 0) {
      return const VerificationOutcome.invalid(VerificationFailure.revoked);
    }
    return const VerificationOutcome.valid();
  }
}

class _ParsedStatusListJwt {
  const _ParsedStatusListJwt({
    required this.header,
    required this.claims,
    required this.signingInput,
    required this.signature,
  });

  final Map<String, Object?> header;
  final Map<String, Object?> claims;
  final Uint8List signingInput;
  final Uint8List signature;
}

_ParsedStatusListJwt _parseStatusListJwt(String compactJwt) {
  final parts = compactJwt.split('.');
  if (parts.length != 3) {
    throw const FormatException('Status List JWT must have three parts.');
  }
  final header = _decodeJsonObject(parts[0], 'protected header');
  final claims = _decodeJsonObject(parts[1], 'JWT payload');
  final signature = _decodeBase64Url(parts[2], 'signature');
  if (signature.length != 64) {
    throw const FormatException('An ES256 signature must be 64 bytes.');
  }
  return _ParsedStatusListJwt(
    header: header,
    claims: claims,
    signingInput: Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}')),
    signature: Uint8List.fromList(signature),
  );
}

Map<String, Object?> _decodeJsonObject(String encoded, String field) {
  final decoded = jsonDecode(utf8.decode(_decodeBase64Url(encoded, field)));
  if (decoded is! Map) {
    throw FormatException('Status List JWT $field must be a JSON object.');
  }
  final result = <String, Object?>{};
  for (final entry in decoded.entries) {
    if (entry.key is! String) {
      throw FormatException('Status List JWT $field keys must be strings.');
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

bool _isUsablePublicJwk(Map<String, Object?> jwk) {
  if (jwk['kty'] != 'EC' ||
      jwk['crv'] != 'P-256' ||
      jwk.containsKey('d') ||
      (jwk['alg'] != null && jwk['alg'] != 'ES256') ||
      (jwk['use'] != null && jwk['use'] != 'sig')) {
    return false;
  }
  try {
    return _decodeBase64Url(jwk['x'] as String, 'JWK x').length == 32 &&
        _decodeBase64Url(jwk['y'] as String, 'JWK y').length == 32;
  } catch (_) {
    return false;
  }
}

/// Inflates zlib data chunk by chunk, failing once the output exceeds
/// [maxBytes] instead of materialising the whole result first.
List<int> _inflateWithLimit(List<int> compressed, int maxBytes) {
  final output = _LimitedBytesSink(maxBytes);
  final input = ZLibDecoder().startChunkedConversion(output);
  input.add(compressed);
  input.close();
  return output.bytes;
}

class _LimitedBytesSink implements Sink<List<int>> {
  _LimitedBytesSink(this.maxBytes);

  final int maxBytes;
  final BytesBuilder _builder = BytesBuilder(copy: false);

  List<int> get bytes => _builder.takeBytes();

  @override
  void add(List<int> chunk) {
    if (_builder.length + chunk.length > maxBytes) {
      throw const FormatException('Status List bitstring is too large.');
    }
    _builder.add(chunk);
  }

  @override
  void close() {}
}
