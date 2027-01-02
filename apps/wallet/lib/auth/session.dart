import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// The wallet's sign-in with the issuer backend.
class Session {
  const Session({
    required this.token,
    required this.subject,
    this.linked = false,
  });

  factory Session.fromJson(Map<String, Object?> json) => Session(
    token: json['token']! as String,
    subject: json['subject']! as String,
    linked: json['linked'] as bool? ?? false,
  );

  /// Bearer token (`ciw_s_…`); only its hash is stored on the server.
  final String token;
  final String subject;

  /// This session has enrolled or re-linked this phone's device key.
  final bool linked;

  Session copyWith({bool? linked}) =>
      Session(token: token, subject: subject, linked: linked ?? this.linked);

  Map<String, Object?> toJson() => {
    'token': token,
    'subject': subject,
    'linked': linked,
  };
}

/// Where the session is kept between app launches, together with the
/// server's ID for this phone's device key (set once the key is enrolled).
abstract interface class SessionStore {
  Future<Session?> read();
  Future<void> write(Session session);
  Future<void> clear();

  /// The enrolled device ID of the key in the Keystore. A key without one was
  /// never enrolled (set-up stopped halfway) and is replaced, never re-linked
  /// without attestation. Kept across sign-outs, like the key itself.
  Future<int?> readDeviceId();
  Future<void> writeDeviceId(int id);
  Future<void> clearDeviceId();
}

/// In memory only: tests, and a fallback nobody ships.
class MemorySessionStore implements SessionStore {
  Session? session;
  int? deviceId;

  @override
  Future<Session?> read() async => session;
  @override
  Future<void> write(Session value) async => session = value;
  @override
  Future<void> clear() async => session = null;
  @override
  Future<int?> readDeviceId() async => deviceId;
  @override
  Future<void> writeDeviceId(int id) async => deviceId = id;
  @override
  Future<void> clearDeviceId() async => deviceId = null;
}

/// Encrypted with a key in the Android Keystore (flutter_secure_storage), and
/// excluded from backups like everything else in this app.
class SecureSessionStore implements SessionStore {
  const SecureSessionStore([this._storage = const FlutterSecureStorage()]);
  final FlutterSecureStorage _storage;
  static const _key = 'wallet_session_v1';
  static const _deviceKey = 'wallet_device_id_v1';

  @override
  Future<Session?> read() async {
    try {
      final raw = await _storage.read(key: _key);
      if (raw == null) return null;
      return Session.fromJson((jsonDecode(raw) as Map).cast<String, Object?>());
    } on Object {
      // Unreadable (for example after a restore onto another phone): the
      // person simply signs in again.
      await clear();
      return null;
    }
  }

  @override
  Future<void> write(Session session) =>
      _storage.write(key: _key, value: jsonEncode(session.toJson()));

  @override
  Future<void> clear() => _storage.delete(key: _key);

  @override
  Future<int?> readDeviceId() async {
    try {
      return int.tryParse(await _storage.read(key: _deviceKey) ?? '');
    } on Object {
      return null;
    }
  }

  @override
  Future<void> writeDeviceId(int id) =>
      _storage.write(key: _deviceKey, value: '$id');

  @override
  Future<void> clearDeviceId() => _storage.delete(key: _deviceKey);
}

final sessionStoreProvider = Provider<SessionStore>(
  (ref) => const SecureSessionStore(),
);
