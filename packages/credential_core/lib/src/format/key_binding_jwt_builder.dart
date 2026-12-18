import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../services/clock.dart';
import '../services/jws_crypto.dart';
import 'sd_jwt.dart';
import 'sd_jwt_disclosure_codec.dart';

/// Builds the holder-signed Key Binding JWT for an SD-JWT presentation.
///
/// The signer owns the device private key and receives only the JWS signing
/// input. The builder supports the package's ES256 presentation profile.
class KeyBindingJwtBuilder {
  KeyBindingJwtBuilder({
    required this.signer,
    this.clock = const SystemClock(),
  });

  final HolderKeySigner signer;
  final Clock clock;

  /// Creates a Key Binding JWT with `sd_hash`, `aud`, and `iat` claims.
  ///
  /// `sd_hash` is calculated from the exact bare SD-JWT serialization,
  /// including its required trailing `~`, before the Key Binding JWT is
  /// appended.
  Future<String> build({
    required String issuerSignedJwt,
    required Iterable<EncodedDisclosure> selectedDisclosures,
    required String audience,
  }) async {
    if (audience.isEmpty) {
      throw ArgumentError.value(audience, 'audience', 'Must not be empty.');
    }
    if (signer.algorithm != 'ES256') {
      throw ArgumentError.value(
        signer.algorithm,
        'signer.algorithm',
        'Only ES256 is supported for Key Binding JWTs.',
      );
    }

    final sdJwt = SdJwt(
      issuerSignedJwt: issuerSignedJwt,
      disclosures: selectedDisclosures.toList(growable: false),
    );
    final sdHash = _base64UrlNoPadding(
      sha256.convert(ascii.encode(sdJwt.toCompactSerialization())).bytes,
    );
    final issuedAt = clock.now().toUtc().millisecondsSinceEpoch ~/ 1000;

    final protectedHeader = <String, Object?>{
      'typ': 'kb+jwt',
      'alg': signer.algorithm,
    };
    final payload = <String, Object?>{
      'sd_hash': sdHash,
      'aud': audience,
      'iat': issuedAt,
    };

    final encodedHeader = _base64UrlNoPadding(
      utf8.encode(jsonEncode(protectedHeader)),
    );
    final encodedPayload = _base64UrlNoPadding(
      utf8.encode(jsonEncode(payload)),
    );
    final signingInput = '$encodedHeader.$encodedPayload';
    final signature = await signer.sign(
      Uint8List.fromList(ascii.encode(signingInput)),
    );
    if (signature.isEmpty) {
      throw StateError('Holder key signer returned an empty signature.');
    }

    return '$signingInput.${_base64UrlNoPadding(signature)}';
  }
}

String _base64UrlNoPadding(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');
