import 'dart:convert';
import 'dart:typed_data';

import '../services/clock.dart';
import '../services/jwk_thumbprint.dart';
import '../services/jws_crypto.dart';

/// The JOSE `typ` of a device enrolment proof.
const String enrolmentProofJwtType = 'enrol+jwt';

/// Builds the self-signed proof a wallet sends when enrolling its device key.
///
/// The proof shows the issuer that the wallet holds the private key for the
/// public key it is enrolling:
///
/// - header: `{"typ": "enrol+jwt", "alg": "ES256", "jwk": <public key>}`
/// - payload: `{"aud": <issuer id>, "nonce": <server challenge>, "iat": <now>}`
///
/// It is signed by the device key itself, through [HolderKeySigner], so on a
/// phone the signature is made inside the Android Keystore or Secure Enclave.
class EnrolmentProofBuilder {
  EnrolmentProofBuilder({
    required this.signer,
    this.clock = const SystemClock(),
  });

  final HolderKeySigner signer;
  final Clock clock;

  Future<String> build({
    required String audience,
    required String nonce,
  }) async {
    if (audience.isEmpty) {
      throw ArgumentError.value(audience, 'audience', 'Must not be empty.');
    }
    if (nonce.isEmpty) {
      throw ArgumentError.value(nonce, 'nonce', 'Must not be empty.');
    }
    if (signer.algorithm != 'ES256') {
      throw ArgumentError.value(
        signer.algorithm,
        'signer.algorithm',
        'Only ES256 is supported for enrolment proofs.',
      );
    }
    final source = signer.publicKeyJwk;
    // Validates the key (public P-256, well-formed coordinates) and copies
    // only the public members into the header.
    jwkThumbprint(source);
    final publicJwk = <String, Object?>{
      'kty': 'EC',
      'crv': 'P-256',
      'x': source['x'],
      'y': source['y'],
    };

    final header = <String, Object?>{
      'typ': enrolmentProofJwtType,
      'alg': 'ES256',
      'jwk': publicJwk,
    };
    final payload = <String, Object?>{
      'aud': audience,
      'nonce': nonce,
      'iat': clock.now().toUtc().millisecondsSinceEpoch ~/ 1000,
    };
    final signingInput =
        '${_b64(utf8.encode(jsonEncode(header)))}.${_b64(utf8.encode(jsonEncode(payload)))}';
    final signature = await signer.sign(
      Uint8List.fromList(ascii.encode(signingInput)),
    );
    if (signature.length != 64) {
      throw StateError('Device key signer must return a 64-byte signature.');
    }
    return '$signingInput.${_b64(signature)}';
  }
}

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
