import 'sd_jwt_disclosure_codec.dart';

/// An issuer-signed JWT and its holder-selected SD-JWT disclosures.
///
/// This represents bare SD-JWT compact serialization, without the holder's
/// Key Binding JWT. RFC 9901 requires the serialized SD-JWT to end with `~`.
class SdJwt {
  SdJwt({
    required this.issuerSignedJwt,
    required List<EncodedDisclosure> disclosures,
  }) : disclosures = List.unmodifiable(disclosures) {
    _validateIssuerSignedJwt(issuerSignedJwt);
  }

  final String issuerSignedJwt;
  final List<EncodedDisclosure> disclosures;

  /// Serializes as `<issuer-signed-JWT>~<disclosure>~...~`.
  String toCompactSerialization() {
    if (disclosures.isEmpty) return '$issuerSignedJwt~';
    return '$issuerSignedJwt~'
        '${disclosures.map((item) => item.encoded).join('~')}~';
  }

  /// Parses an SD-JWT compact serialization and its encoded disclosures.
  ///
  /// [disclosureCodec] can parse disclosures without a random source. A source
  /// is needed only when creating new disclosures.
  factory SdJwt.parse(
    String compactSerialization, {
    SdJwtDisclosureCodec disclosureCodec = const SdJwtDisclosureCodec(),
  }) {
    if (!compactSerialization.endsWith('~')) {
      throw const FormatException(
        'Bare SD-JWT compact serialization must end with "~".',
      );
    }

    final components = compactSerialization.split('~');
    components.removeLast(); // Required final empty component.
    if (components.isEmpty || components.first.isEmpty) {
      throw const FormatException('Missing issuer-signed JWT.');
    }
    final issuerSignedJwt = components.first;
    _validateIssuerSignedJwt(issuerSignedJwt);

    final encodedDisclosureStrings = components.skip(1);
    if (encodedDisclosureStrings.any((value) => value.isEmpty)) {
      throw const FormatException('Disclosure components must not be empty.');
    }

    return SdJwt(
      issuerSignedJwt: issuerSignedJwt,
      disclosures: encodedDisclosureStrings
          .map(disclosureCodec.parseAndDigest)
          .toList(growable: false),
    );
  }
}

void _validateIssuerSignedJwt(String jwt) {
  final parts = jwt.split('.');
  if (parts.length != 3 || parts.any((part) => part.isEmpty)) {
    throw const FormatException(
      'Issuer-signed JWT must have three non-empty compact JWS parts.',
    );
  }
}
