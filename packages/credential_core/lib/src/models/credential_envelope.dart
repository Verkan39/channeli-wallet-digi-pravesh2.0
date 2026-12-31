/// The JOSE `typ` header value required on every issuer-signed credential JWT.
///
/// Explicit typing (RFC 8725) stops another JWT signed by the issuer key, such
/// as a Status List token, from being accepted as a credential. The value
/// follows RFC 9901's `<application>+sd-jwt` pattern for Channel i Wallet.
const String credentialJwtType = 'ciw+sd-jwt';

/// The payload fields and signing key identifier for an issuer-signed SD-JWT.
///
/// The JOSE signature itself is represented separately as the compact JWT
/// string. This model covers the signed payload fields documented in the
/// project contract: issuer, credential ID and validity, holder confirmation
/// key, status-list reference, and disclosure digests.
class CredentialEnvelope {
  CredentialEnvelope({
    required this.issuer,
    required this.jti,
    required this.issuedAt,
    required this.expiresAt,
    required Map<String, Object?> holderKeyJwk,
    required this.statusListUri,
    required this.statusListIndex,
    required List<String> disclosureDigests,
    required this.keyId,
    this.disclosureAlgorithm = 'sha-256',
    this.signingAlgorithm = 'ES256',
  })  : holderKeyJwk = Map.unmodifiable(holderKeyJwk),
        disclosureDigests = List.unmodifiable(disclosureDigests) {
    if (issuer.isEmpty) {
      throw ArgumentError.value(issuer, 'issuer', 'Must not be empty.');
    }
    if (jti.isEmpty) {
      throw ArgumentError.value(jti, 'jti', 'Must not be empty.');
    }
    if (keyId.isEmpty) {
      throw ArgumentError.value(keyId, 'keyId', 'Must not be empty.');
    }
    if (!expiresAt.isAfter(issuedAt)) {
      throw ArgumentError.value(
        expiresAt,
        'expiresAt',
        'Must be later than issuedAt.',
      );
    }
    if (statusListUri.isEmpty) {
      throw ArgumentError.value(
        statusListUri,
        'statusListUri',
        'Must not be empty.',
      );
    }
    if (statusListIndex < 0) {
      throw ArgumentError.value(
        statusListIndex,
        'statusListIndex',
        'Must not be negative.',
      );
    }
    if (holderKeyJwk.isEmpty) {
      throw ArgumentError.value(
        holderKeyJwk,
        'holderKeyJwk',
        'Must not be empty.',
      );
    }
    if (disclosureAlgorithm != 'sha-256') {
      throw ArgumentError.value(
        disclosureAlgorithm,
        'disclosureAlgorithm',
        'Only sha-256 is supported by the format contract.',
      );
    }
  }

  final String issuer;
  final String jti;
  final DateTime issuedAt;
  final DateTime expiresAt;

  /// Public device JWK from the SD-JWT `cnf.jwk` claim.
  final Map<String, Object?> holderKeyJwk;

  final String statusListUri;
  final int statusListIndex;
  final List<String> disclosureDigests;
  final String keyId;
  final String disclosureAlgorithm;
  final String signingAlgorithm;

  /// Serializes the payload fields. The JOSE header is in [toJoseHeaderJson].
  Map<String, Object?> toJson() => {
        'iss': issuer,
        'jti': jti,
        'iat': _unixSeconds(issuedAt),
        'exp': _unixSeconds(expiresAt),
        'cnf': {'jwk': holderKeyJwk},
        'status': {
          'status_list': {'uri': statusListUri, 'idx': statusListIndex},
        },
        '_sd_alg': disclosureAlgorithm,
        '_sd': disclosureDigests,
      };

  /// Serializes the JOSE header associated with this signed credential.
  Map<String, Object?> toJoseHeaderJson() => {
        'alg': signingAlgorithm,
        'kid': keyId,
        'typ': credentialJwtType,
      };

  factory CredentialEnvelope.fromJson(
    Map<String, Object?> json, {
    required String keyId,
    String signingAlgorithm = 'ES256',
  }) {
    final cnf = _asObjectMap(json['cnf'], 'cnf');
    final jwk = _asObjectMap(cnf['jwk'], 'cnf.jwk');
    final status = _asObjectMap(json['status'], 'status');
    final statusList = _asObjectMap(
      status['status_list'],
      'status.status_list',
    );
    final rawDigests = json['_sd'];
    if (rawDigests is! List) {
      throw const FormatException('"_sd" must be a list.');
    }

    return CredentialEnvelope(
      issuer: _asString(json['iss'], 'iss'),
      jti: _asString(json['jti'], 'jti'),
      issuedAt: _dateTimeFromUnix(json['iat'], 'iat'),
      expiresAt: _dateTimeFromUnix(json['exp'], 'exp'),
      holderKeyJwk: jwk,
      statusListUri: _asString(statusList['uri'], 'status.status_list.uri'),
      statusListIndex: _asInt(statusList['idx'], 'status.status_list.idx'),
      disclosureDigests: rawDigests
          .asMap()
          .entries
          .map((entry) => _asString(entry.value, '_sd[${entry.key}]'))
          .toList(growable: false),
      keyId: keyId,
      disclosureAlgorithm: _asString(json['_sd_alg'], '_sd_alg'),
      signingAlgorithm: signingAlgorithm,
    );
  }
}

Map<String, Object?> _asObjectMap(Object? value, String field) {
  if (value is! Map) {
    throw FormatException('"$field" must be an object.');
  }
  return value.map((key, value) {
    if (key is! String) {
      throw FormatException('"$field" must have string keys.');
    }
    return MapEntry(key, value);
  });
}

String _asString(Object? value, String field) {
  if (value is! String) {
    throw FormatException('"$field" must be a string.');
  }
  return value;
}

int _asInt(Object? value, String field) {
  if (value is! int) {
    throw FormatException('"$field" must be an integer.');
  }
  return value;
}

DateTime _dateTimeFromUnix(Object? value, String field) =>
    DateTime.fromMillisecondsSinceEpoch(_asInt(value, field) * 1000,
        isUtc: true);

int _unixSeconds(DateTime value) =>
    value.toUtc().millisecondsSinceEpoch ~/ 1000;
