import 'dart:convert';

import 'package:crypto/crypto.dart';

import '../models/disclosure.dart';
import '../models/credential_type.dart';
import '../services/secure_random_source.dart';

/// An SD-JWT disclosure together with its encoded form and signed digest.
class EncodedDisclosure {
  const EncodedDisclosure({
    required this.disclosure,
    required this.encoded,
    required this.digest,
  });

  final Disclosure disclosure;

  /// Base64URL-encoded JSON disclosure array, without padding.
  final String encoded;

  /// Base64URL-encoded SHA-256 digest of the ASCII bytes in [encoded].
  final String digest;
}

/// Encodes, parses, and hashes individual SD-JWT disclosures.
class SdJwtDisclosureCodec {
  const SdJwtDisclosureCodec({SecureRandomSource? randomSource})
      : _randomSource = randomSource;

  static const int saltLengthBytes = 16;

  final SecureRandomSource? _randomSource;

  /// Creates a disclosure with a fresh 128-bit random salt.
  ///
  /// Throws [ArgumentError] when the claim is not documented for
  /// [credentialType] or its value breaks the claim's value rule.
  Future<EncodedDisclosure> create({
    required CredentialType credentialType,
    required String claimName,
    required Object? claimValue,
  }) async {
    credentialType.validateClaimValue(claimName, claimValue);
    final randomSource = _randomSource;
    if (randomSource == null) {
      throw StateError(
        'A SecureRandomSource is required to create disclosures.',
      );
    }
    final saltBytes = await randomSource.nextBytes(saltLengthBytes);
    if (saltBytes.length != saltLengthBytes) {
      throw StateError(
        'SecureRandomSource must return exactly $saltLengthBytes bytes.',
      );
    }

    final disclosure = Disclosure(
      salt: _base64UrlEncodeNoPadding(saltBytes),
      claimName: claimName,
      claimValue: claimValue,
    );
    return encode(disclosure);
  }

  /// Creates one independently salted disclosure for every claim in [claims].
  Future<List<EncodedDisclosure>> createAll({
    required Map<String, Object?> claims,
    required CredentialType credentialType,
  }) async {
    // Validate every claim before drawing any randomness, so a bad claim
    // never leaves a partially created set.
    for (final entry in claims.entries) {
      credentialType.validateClaimValue(entry.key, entry.value);
    }
    final disclosures = <EncodedDisclosure>[];
    for (final entry in claims.entries) {
      disclosures.add(
        await create(
          credentialType: credentialType,
          claimName: entry.key,
          claimValue: entry.value,
        ),
      );
    }
    return List.unmodifiable(disclosures);
  }

  /// Encodes an existing semantic disclosure and calculates its digest.
  EncodedDisclosure encode(Disclosure disclosure) {
    if (disclosure.salt.isEmpty) {
      throw ArgumentError.value(disclosure.salt, 'salt', 'Must not be empty.');
    }
    if (disclosure.claimName.isEmpty) {
      throw ArgumentError.value(
        disclosure.claimName,
        'claimName',
        'Must not be empty.',
      );
    }

    final jsonBytes = utf8.encode(
      jsonEncode([
        disclosure.salt,
        disclosure.claimName,
        disclosure.claimValue,
      ]),
    );
    final encoded = _base64UrlEncodeNoPadding(jsonBytes);
    return EncodedDisclosure(
      disclosure: disclosure,
      encoded: encoded,
      digest: digestEncoded(encoded),
    );
  }

  /// Parses a Base64URL disclosure array into its semantic model.
  Disclosure parse(String encodedDisclosure) {
    final bytes = _base64UrlDecode(encodedDisclosure);
    final decoded = jsonDecode(utf8.decode(bytes));
    if (decoded is! List || decoded.length != 3) {
      throw const FormatException(
        'An SD-JWT object-property disclosure must be a three-item array.',
      );
    }
    final salt = decoded[0];
    final claimName = decoded[1];
    if (salt is! String || salt.isEmpty) {
      throw const FormatException(
          'Disclosure salt must be a non-empty string.');
    }
    if (claimName is! String || claimName.isEmpty) {
      throw const FormatException('Disclosure claim name must be non-empty.');
    }
    return Disclosure(
      salt: salt,
      claimName: claimName,
      claimValue: decoded[2],
    );
  }

  /// Computes the SD-JWT digest for an already encoded disclosure string.
  String digestEncoded(String encodedDisclosure) {
    final digestBytes = sha256.convert(ascii.encode(encodedDisclosure)).bytes;
    return _base64UrlEncodeNoPadding(digestBytes);
  }

  /// Parses [encodedDisclosure] and returns its digest as an encoded result.
  EncodedDisclosure parseAndDigest(String encodedDisclosure) =>
      EncodedDisclosure(
        disclosure: parse(encodedDisclosure),
        encoded: encodedDisclosure,
        digest: digestEncoded(encodedDisclosure),
      );
}

/// Selects the disclosures approved for a presentation, preserving their
/// original order. Throws if an approved claim is absent or appears more than
/// once in the held disclosure set.
class DisclosureSelector {
  const DisclosureSelector._();

  static List<EncodedDisclosure> select({
    required Iterable<EncodedDisclosure> heldDisclosures,
    required Set<String> approvedClaimNames,
  }) {
    final selected = <EncodedDisclosure>[];
    final foundNames = <String>{};

    for (final encodedDisclosure in heldDisclosures) {
      final claimName = encodedDisclosure.disclosure.claimName;
      if (!approvedClaimNames.contains(claimName)) continue;
      if (!foundNames.add(claimName)) {
        throw ArgumentError(
            'Multiple held disclosures found for "$claimName".');
      }
      selected.add(encodedDisclosure);
    }

    final missingNames = approvedClaimNames.difference(foundNames);
    if (missingNames.isNotEmpty) {
      throw ArgumentError(
        'No held disclosure found for approved claim(s): '
        '${missingNames.join(', ')}.',
      );
    }
    return List.unmodifiable(selected);
  }
}

String _base64UrlEncodeNoPadding(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

List<int> _base64UrlDecode(String value) {
  if (value.isEmpty || !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    throw const FormatException('Invalid unpadded Base64URL value.');
  }
  final standardBase64 = value.replaceAll('-', '+').replaceAll('_', '/');
  final padded = standardBase64.padRight(
    (standardBase64.length + 3) ~/ 4 * 4,
    '=',
  );
  return base64.decode(padded);
}
