import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;

import '../config/app_config.dart';

/// The issuer backend's wallet API (backend/API.md).

/// An API error: `{"error": "<code>", "detail": "…", …extra}`.
class ApiException implements Exception {
  const ApiException(
    this.status,
    this.code,
    this.detail, [
    this.body = const {},
  ]);

  final int status;
  final String code;

  /// The server's English message; screens show their own text instead.
  final String detail;
  final Map<String, Object?> body;

  @override
  String toString() => 'ApiException($status $code: $detail)';
}

/// `401`: this session no longer works (`reason` as in API.md "Ended sessions",
/// or `invalid` for an unknown token).
class SessionEndedException implements Exception {
  const SessionEndedException(this.reason, {this.endedAt, this.detail});

  final String reason;
  final DateTime? endedAt;
  final String? detail;

  /// The wallet moved to another phone, or an admin removed this one: the
  /// key and credentials on this phone are useless now.
  bool get deviceGone =>
      reason == 'device_replaced' || reason == 'device_revoked';

  @override
  String toString() => 'SessionEndedException($reason)';
}

/// No answer from the server (offline, timeout, or not reachable).
class NetworkException implements Exception {
  const NetworkException(this.cause);
  final Object cause;

  @override
  String toString() => 'NetworkException($cause)';
}

class ActiveDevice {
  const ActiveDevice({
    required this.id,
    required this.platform,
    this.registeredAt,
  });

  factory ActiveDevice.fromJson(Map<String, Object?> json) => ActiveDevice(
    id: json['id']! as int,
    platform: json['platform'] as String? ?? 'unknown',
    registeredAt: DateTime.tryParse(json['registered_at'] as String? ?? '')
        ?.toLocal(),
  );

  final int id;
  final String platform;
  final DateTime? registeredAt;
}

class Me {
  const Me({
    required this.subject,
    this.name,
    this.account,
    this.deviceId,
    this.otherDevice,
    this.signInRequired = false,
  });

  factory Me.fromJson(Map<String, Object?> json) => Me(
    subject: json['subject']! as String,
    name: json['name'] as String?,
    account: json['account'] as String?,
    deviceId: (json['device'] as Map?)?['id'] as int?,
    otherDevice: json['other_device'] is Map
        ? ActiveDevice.fromJson((json['other_device']! as Map).cast())
        : null,
    signInRequired: json['sign_in_required'] as bool? ?? false,
  );

  final String subject;
  final String? name;

  /// The Channel i username (or enrolment number) to show; never the
  /// internal `subject`.
  final String? account;

  /// This phone's enrolled device, if this session is linked to it.
  final int? deviceId;

  /// The person's active device when it is a different phone.
  final ActiveDevice? otherDevice;
  final bool signInRequired;
}

class TokenResponse {
  const TokenResponse({required this.accessToken, required this.subject});
  final String accessToken;
  final String subject;
}

class EnrolResult {
  const EnrolResult({
    required this.deviceId,
    required this.created,
    required this.securityLevel,
    required this.attestationVerified,
  });

  final int deviceId;

  /// `true` for a new enrolment, `false` when an existing key was re-linked.
  final bool created;
  final String securityLevel;
  final bool attestationVerified;
}

/// One credential's metadata, as in the sync response's `active` list.
class CredentialInfo {
  const CredentialInfo({
    required this.slot,
    required this.credentialType,
    required this.jti,
    required this.issuedAt,
    required this.expiresAt,
    required this.status,
  });

  factory CredentialInfo.fromJson(Map<String, Object?> json) => CredentialInfo(
    slot: json['slot']! as String,
    credentialType: json['credential_type']! as String,
    jti: json['jti']! as String,
    issuedAt: DateTime.parse(json['issued_at']! as String),
    expiresAt: DateTime.parse(json['expires_at']! as String),
    status: json['status'] as String? ?? 'valid',
  );

  /// `student`, `residence`, or `facultyStaff:<role>`.
  final String slot;
  final String credentialType;
  final String jti;
  final DateTime issuedAt;
  final DateTime expiresAt;

  /// `valid`, `expiring_soon`, `expired` or `revoked`.
  final String status;
}

/// A newly issued credential: its metadata and the signed SD-JWT.
class IssuedCredential {
  const IssuedCredential(this.info, this.sdJwt);
  final CredentialInfo info;
  final String sdJwt;
}

/// `POST /api/credentials/sync` (backend/API.md, "Credentials").
class SyncResponse {
  const SyncResponse({
    required this.credentials,
    required this.delete,
    required this.active,
    this.signInRequired = false,
  });

  factory SyncResponse.fromJson(Map<String, Object?> json) => SyncResponse(
    credentials: [
      for (final c in (json['credentials'] as List? ?? const []).cast<Map>())
        IssuedCredential(
          CredentialInfo.fromJson(c.cast()),
          c['sd_jwt']! as String,
        ),
    ],
    delete: (json['delete'] as List? ?? const []).cast<String>(),
    active: [
      for (final c in (json['active'] as List? ?? const []).cast<Map>())
        CredentialInfo.fromJson(c.cast()),
    ],
    signInRequired: json['sign_in_required'] as bool? ?? false,
  );

  final List<IssuedCredential> credentials;

  /// Held credential IDs to discard.
  final List<String> delete;

  /// The newest usable credential per slot after this sync.
  final List<CredentialInfo> active;
  final bool signInRequired;
}

abstract interface class IssuerApi {
  Future<TokenResponse> exchangeCode({
    required String code,
    required String codeVerifier,
    required String redirectUri,
  });
  Future<String> challenge(String token);
  Future<EnrolResult> enrol(
    String token, {
    required String proof,
    List<String>? attestationChain,
    bool replaceExisting = false,
  });
  Future<Me> me(String token);
  Future<void> logout(String token);

  /// [held] lists the IDs of the credentials this phone stores.
  Future<SyncResponse> sync(String token, {required List<String> held});

  /// The issuer's public signing keys (`/.well-known/jwks.json`).
  Future<List<Map<String, Object?>>> jwks();
}

class HttpIssuerApi implements IssuerApi {
  HttpIssuerApi(
    this._base, {
    http.Client? client,
    this.timeout = const Duration(seconds: 20),
  }) : _client = client ?? http.Client();

  final Uri _base;
  final http.Client _client;
  final Duration timeout;

  @override
  Future<TokenResponse> exchangeCode({
    required String code,
    required String codeVerifier,
    required String redirectUri,
  }) async {
    final body = await _send(
      'POST',
      '/api/auth/token',
      body: {
        'code': code,
        'code_verifier': codeVerifier,
        'redirect_uri': redirectUri,
      },
    );
    return TokenResponse(
      accessToken: body['access_token']! as String,
      subject: body['subject']! as String,
    );
  }

  @override
  Future<String> challenge(String token) async =>
      (await _send(
            'POST',
            '/api/devices/challenge',
            token: token,
            body: {},
          ))['nonce']!
          as String;

  @override
  Future<EnrolResult> enrol(
    String token, {
    required String proof,
    List<String>? attestationChain,
    bool replaceExisting = false,
  }) async {
    final (status, body) = await _sendWithStatus(
      'POST',
      '/api/devices/enrol',
      token: token,
      body: {
        'proof': proof,
        'platform': 'android',
        'attestation_chain': ?attestationChain,
        if (replaceExisting) 'replace_existing': true,
      },
    );
    final attestation =
        (body['attestation'] as Map?)?.cast<String, Object?>() ?? {};
    return EnrolResult(
      deviceId: body['id']! as int,
      created: status == 201,
      securityLevel: attestation['security_level'] as String? ?? 'unknown',
      attestationVerified: attestation['verified'] as bool? ?? false,
    );
  }

  @override
  Future<Me> me(String token) async =>
      Me.fromJson(await _send('GET', '/api/me', token: token));

  @override
  Future<void> logout(String token) async {
    await _send('POST', '/api/auth/logout', token: token, body: {});
  }

  @override
  Future<SyncResponse> sync(String token, {required List<String> held}) async =>
      SyncResponse.fromJson(
        await _send(
          'POST',
          '/api/credentials/sync',
          token: token,
          body: {'held': held},
        ),
      );

  @override
  Future<List<Map<String, Object?>>> jwks() async {
    final keys = (await _send('GET', '/.well-known/jwks.json'))['keys'];
    if (keys is! List) return const [];
    return [
      for (final k in keys)
        if (k is Map) k.cast<String, Object?>(),
    ];
  }

  Future<Map<String, Object?>> _send(
    String method,
    String path, {
    String? token,
    Map<String, Object?>? body,
  }) async =>
      (await _sendWithStatus(method, path, token: token, body: body)).$2;

  Future<(int, Map<String, Object?>)> _sendWithStatus(
    String method,
    String path, {
    String? token,
    Map<String, Object?>? body,
  }) async {
    final request = http.Request(method, _base.resolve(path))
      ..headers['Accept'] = 'application/json';
    if (token != null) request.headers['Authorization'] = 'Bearer $token';
    if (body != null) {
      request.headers['Content-Type'] = 'application/json';
      request.body = jsonEncode(body);
    }
    final http.Response response;
    try {
      response = await http.Response.fromStream(
        await _client.send(request).timeout(timeout),
      );
    } on TimeoutException catch (e) {
      throw NetworkException(e);
    } on SocketException catch (e) {
      throw NetworkException(e);
    } on http.ClientException catch (e) {
      throw NetworkException(e);
    }
    final json = _decode(response);
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return (response.statusCode, json);
    }
    if (response.statusCode == 401) {
      throw SessionEndedException(
        json['error'] == 'session_ended'
            ? json['reason'] as String? ?? 'revoked'
            : 'invalid',
        endedAt: DateTime.tryParse(json['ended_at'] as String? ?? '')
            ?.toLocal(),
        detail: json['detail'] as String?,
      );
    }
    throw ApiException(
      response.statusCode,
      json['error'] as String? ?? 'http_${response.statusCode}',
      json['detail'] as String? ?? '',
      json,
    );
  }

  static Map<String, Object?> _decode(http.Response response) {
    if (response.body.isEmpty) return const {};
    try {
      final value = jsonDecode(response.body);
      return value is Map ? value.cast<String, Object?>() : const {};
    } on FormatException {
      return const {};
    }
  }
}

final issuerApiProvider = Provider<IssuerApi>(
  (ref) => HttpIssuerApi(ref.watch(appConfigProvider).backendUrl),
);
