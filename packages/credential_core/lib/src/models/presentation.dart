import 'dart:convert';

import '../format/sd_jwt_disclosure_codec.dart';
import 'disclosure.dart';

/// A parsed presentation containing an issuer JWT, selected disclosures, and
/// the holder's key-binding JWT.
///
/// [toJson] is a structured application representation. Compact SD-JWT+KB
/// serialization is available through [toCompactSerialization].
class Presentation {
  Presentation({
    required this.issuerSignedJwt,
    required List<Disclosure> disclosures,
    required this.keyBindingJwt,
    List<String>? encodedDisclosures,
  })  : disclosures = List.unmodifiable(disclosures),
        encodedDisclosures = List.unmodifiable(
          encodedDisclosures ??
              disclosures
                  .map((disclosure) =>
                      const SdJwtDisclosureCodec().encode(disclosure).encoded)
                  .toList(growable: false),
        ) {
    if (this.encodedDisclosures.length != this.disclosures.length) {
      throw ArgumentError(
        'The encoded disclosure count must match the disclosure count.',
      );
    }
    if (issuerSignedJwt.isEmpty || keyBindingJwt.isEmpty) {
      throw ArgumentError('Issuer JWT and Key Binding JWT must not be empty.');
    }
    if (this.encodedDisclosures.any((encoded) => encoded.isEmpty)) {
      throw ArgumentError('Encoded disclosures must not be empty.');
    }
  }

  /// Creates a presentation from the exact encoded disclosures selected by
  /// the holder. Their original encoded strings are retained for compact
  /// serialization and `sd_hash` calculation by the key-binding step.
  factory Presentation.fromSelectedDisclosures({
    required String issuerSignedJwt,
    required Iterable<EncodedDisclosure> selectedDisclosures,
    required String keyBindingJwt,
  }) {
    final selected = selectedDisclosures.toList(growable: false);
    return Presentation(
      issuerSignedJwt: issuerSignedJwt,
      disclosures: selected.map((item) => item.disclosure).toList(),
      encodedDisclosures: selected.map((item) => item.encoded).toList(),
      keyBindingJwt: keyBindingJwt,
    );
  }

  /// Parses the compact SD-JWT+KB form, preserving the exact disclosure
  /// strings while decoding their semantic values.
  ///
  /// This performs structural parsing only. Signature and claim validation
  /// belong to the verification pipeline.
  factory Presentation.parseCompactSerialization(
    String compactSerialization, {
    SdJwtDisclosureCodec disclosureCodec = const SdJwtDisclosureCodec(),
  }) {
    final components = compactSerialization.split('~');
    if (components.length < 2 || components.any((part) => part.isEmpty)) {
      throw const FormatException(
        'SD-JWT+KB serialization has missing or empty components.',
      );
    }

    final issuerSignedJwt = components.first;
    final keyBindingJwt = components.last;
    _validateCompactJwt(issuerSignedJwt, 'issuer-signed JWT');
    _validateCompactJwt(keyBindingJwt, 'Key Binding JWT');

    final selectedDisclosures = components
        .skip(1)
        .take(components.length - 2)
        .map(disclosureCodec.parseAndDigest)
        .toList(growable: false);

    return Presentation.fromSelectedDisclosures(
      issuerSignedJwt: issuerSignedJwt,
      selectedDisclosures: selectedDisclosures,
      keyBindingJwt: keyBindingJwt,
    );
  }

  final String issuerSignedJwt;
  final List<Disclosure> disclosures;
  final List<String> encodedDisclosures;
  final String keyBindingJwt;

  /// Serializes the issuer JWT, selected disclosures, and Key Binding JWT as
  /// SD-JWT+KB compact serialization.
  String toCompactSerialization() {
    if (encodedDisclosures.isEmpty) {
      return '$issuerSignedJwt~$keyBindingJwt';
    }
    final sdJwt = '$issuerSignedJwt~${encodedDisclosures.join('~')}~';
    return '$sdJwt$keyBindingJwt';
  }

  Map<String, Object?> toJson() => {
        'issuer_signed_jwt': issuerSignedJwt,
        'disclosures': disclosures.map((item) => item.toJson()).toList(),
        'encoded_disclosures': encodedDisclosures,
        'key_binding_jwt': keyBindingJwt,
      };

  factory Presentation.fromJson(Map<String, Object?> json) {
    final issuerSignedJwt = json['issuer_signed_jwt'];
    final keyBindingJwt = json['key_binding_jwt'];
    final rawDisclosures = json['disclosures'];
    final rawEncodedDisclosures = json['encoded_disclosures'];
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
    if (rawEncodedDisclosures != null && rawEncodedDisclosures is! List) {
      throw const FormatException('"encoded_disclosures" must be a list.');
    }

    final disclosures = rawDisclosures.asMap().entries.map((entry) {
      final value = entry.value;
      if (value is! Map) {
        throw FormatException('"disclosures[${entry.key}]" must be an object.');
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
    }).toList(growable: false);

    List<String>? encodedDisclosures;
    if (rawEncodedDisclosures is List) {
      encodedDisclosures = rawEncodedDisclosures.asMap().entries.map((e) {
        final value = e.value;
        if (value is! String || value.isEmpty) {
          throw FormatException(
            '"encoded_disclosures[${e.key}]" must be a non-empty string.',
          );
        }
        return value;
      }).toList(growable: false);
    }

    return Presentation(
      issuerSignedJwt: issuerSignedJwt,
      disclosures: disclosures,
      encodedDisclosures: encodedDisclosures,
      keyBindingJwt: keyBindingJwt,
    );
  }
}

void _validateCompactJwt(String jwt, String field) {
  final parts = jwt.split('.');
  if (parts.length != 3 ||
      parts.any(
        (part) => !_isCanonicalBase64Url(part),
      )) {
    throw FormatException(
      '$field must have three non-empty Base64URL compact JWS parts.',
    );
  }
}

bool _isCanonicalBase64Url(String value) {
  if (value.isEmpty ||
      !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value) ||
      value.length % 4 == 1) {
    return false;
  }
  try {
    final standard = value.replaceAll('-', '+').replaceAll('_', '/');
    final padded = standard.padRight((standard.length + 3) ~/ 4 * 4, '=');
    final decoded = base64.decode(padded);
    return base64Url.encode(decoded).replaceAll('=', '') == value;
  } on FormatException {
    return false;
  }
}
