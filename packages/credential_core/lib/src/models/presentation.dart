import 'disclosure.dart';

/// A parsed presentation containing an issuer JWT, selected disclosures, and
/// the holder's key-binding JWT.
///
/// [toJson] is a structured application representation. Compact SD-JWT+KB
/// serialization is implemented by the format codec in a later milestone.
class Presentation {
  Presentation({
    required this.issuerSignedJwt,
    required List<Disclosure> disclosures,
    required this.keyBindingJwt,
  }) : disclosures = List.unmodifiable(disclosures);

  final String issuerSignedJwt;
  final List<Disclosure> disclosures;
  final String keyBindingJwt;

  Map<String, Object?> toJson() => {
        'issuer_signed_jwt': issuerSignedJwt,
        'disclosures': disclosures.map((item) => item.toJson()).toList(),
        'key_binding_jwt': keyBindingJwt,
      };

  factory Presentation.fromJson(Map<String, Object?> json) {
    final issuerSignedJwt = json['issuer_signed_jwt'];
    final keyBindingJwt = json['key_binding_jwt'];
    final rawDisclosures = json['disclosures'];
    if (issuerSignedJwt is! String || issuerSignedJwt.isEmpty) {
      throw const FormatException(
        '"issuer_signed_jwt" must be a non-empty string.',
      );
    }
    if (keyBindingJwt is! String || keyBindingJwt.isEmpty) {
      throw const FormatException(
        '"key_binding_jwt" must be a non-empty string.',
      );
    }
    if (rawDisclosures is! List) {
      throw const FormatException('"disclosures" must be a list.');
    }

    return Presentation(
      issuerSignedJwt: issuerSignedJwt,
      disclosures: rawDisclosures.asMap().entries.map((entry) {
        final value = entry.value;
        if (value is! Map) {
          throw FormatException(
              '"disclosures[${entry.key}]" must be an object.');
        }
        final disclosureJson = value.map((key, value) {
          if (key is! String) {
            throw FormatException(
              '"disclosures[${entry.key}]" must have string keys.',
            );
          }
          return MapEntry(key, value);
        });
        return Disclosure.fromJson(disclosureJson);
      }).toList(growable: false),
      keyBindingJwt: keyBindingJwt,
    );
  }
}
