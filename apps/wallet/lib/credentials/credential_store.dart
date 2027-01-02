import 'dart:convert';

import 'package:credential_core/credential_core.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// One card on this phone.
///
/// [sdJwt] is the signed credential that can be shared. It is dropped (set to
/// null) when the issuer says to discard it, but the card stays, greyed out
/// as Expired or Revoked, until a new credential for the same [slot] arrives.
class StoredCredential {
  const StoredCredential({
    required this.slot,
    required this.type,
    required this.jti,
    required this.issuedAt,
    required this.expiresAt,
    required this.claims,
    this.sdJwt,
    this.revoked = false,
  });

  factory StoredCredential.fromJson(Map<String, Object?> json) =>
      StoredCredential(
        slot: json['slot']! as String,
        type: CredentialType.values.byName(json['type']! as String),
        jti: json['jti']! as String,
        issuedAt: DateTime.parse(json['issued_at']! as String),
        expiresAt: DateTime.parse(json['expires_at']! as String),
        claims: (json['claims']! as Map).cast<String, Object?>(),
        sdJwt: json['sd_jwt'] as String?,
        revoked: json['revoked'] as bool? ?? false,
      );

  /// `student`, `residence`, or `facultyStaff:<role>`: one card per slot.
  final String slot;
  final CredentialType type;
  final String jti;
  final DateTime issuedAt;
  final DateTime expiresAt;

  /// Every claim, verified against the issuer's signature when received.
  final Map<String, Object?> claims;
  final String? sdJwt;
  final bool revoked;

  /// Still held, so it can be shared (W5) and counts as held when syncing.
  bool get held => sdJwt != null;

  CredentialDisplayStatus status(DateTime now) =>
      credentialDisplayStatus(expiresAt: expiresAt, now: now, revoked: revoked);

  StoredCredential discarded({required bool revoked}) => StoredCredential(
    slot: slot,
    type: type,
    jti: jti,
    issuedAt: issuedAt,
    expiresAt: expiresAt,
    claims: claims,
    revoked: revoked,
  );

  StoredCredential withRevoked() => StoredCredential(
    slot: slot,
    type: type,
    jti: jti,
    issuedAt: issuedAt,
    expiresAt: expiresAt,
    claims: claims,
    sdJwt: sdJwt,
    revoked: true,
  );

  Map<String, Object?> toJson() => {
    'slot': slot,
    'type': type.name,
    'jti': jti,
    'issued_at': issuedAt.toUtc().toIso8601String(),
    'expires_at': expiresAt.toUtc().toIso8601String(),
    'claims': claims,
    'sd_jwt': sdJwt,
    'revoked': revoked,
  };
}

/// Everything W4 keeps on the phone for one signed-in person.
class WalletData {
  const WalletData({
    required this.subject,
    this.cards = const [],
    this.lastSync,
    this.failingSince,
    this.issuerKeys = const [],
  });

  factory WalletData.fromJson(Map<String, Object?> json) => WalletData(
    subject: json['subject']! as String,
    cards: [
      for (final c in (json['cards'] as List? ?? const []).cast<Map>())
        StoredCredential.fromJson(c.cast()),
    ],
    lastSync: DateTime.tryParse(json['last_sync'] as String? ?? ''),
    failingSince: DateTime.tryParse(json['failing_since'] as String? ?? ''),
    issuerKeys: [
      for (final k in (json['issuer_keys'] as List? ?? const []).cast<Map>())
        k.cast<String, Object?>(),
    ],
  );

  /// Whose cards these are; another person's sign-in never sees them.
  final String subject;
  final List<StoredCredential> cards;

  /// The last sync the server answered.
  final DateTime? lastSync;

  /// When syncing started failing (offline, server trouble); null after a
  /// successful sync. Screen 8's banner uses it.
  final DateTime? failingSince;

  /// The issuer's public keys from the last JWKS fetch.
  final List<Map<String, Object?>> issuerKeys;

  WalletData copyWith({
    List<StoredCredential>? cards,
    DateTime? lastSync,
    DateTime? failingSince,
    bool clearFailing = false,
    List<Map<String, Object?>>? issuerKeys,
  }) => WalletData(
    subject: subject,
    cards: cards ?? this.cards,
    lastSync: lastSync ?? this.lastSync,
    failingSince: clearFailing ? null : (failingSince ?? this.failingSince),
    issuerKeys: issuerKeys ?? this.issuerKeys,
  );

  Map<String, Object?> toJson() => {
    'subject': subject,
    'cards': [for (final c in cards) c.toJson()],
    'last_sync': lastSync?.toUtc().toIso8601String(),
    'failing_since': failingSince?.toUtc().toIso8601String(),
    'issuer_keys': issuerKeys,
  };
}

abstract interface class CredentialStore {
  Future<WalletData?> read();
  Future<void> write(WalletData data);
  Future<void> clear();
}

/// Encrypted with a Keystore key (flutter_secure_storage), never backed up.
class SecureCredentialStore implements CredentialStore {
  const SecureCredentialStore([this._storage = const FlutterSecureStorage()]);
  final FlutterSecureStorage _storage;
  static const _key = 'wallet_credentials_v1';

  @override
  Future<WalletData?> read() async {
    try {
      final raw = await _storage.read(key: _key);
      if (raw == null) return null;
      return WalletData.fromJson((jsonDecode(raw) as Map).cast());
    } on Object {
      // Unreadable: the next sync downloads everything again.
      await clear();
      return null;
    }
  }

  @override
  Future<void> write(WalletData data) =>
      _storage.write(key: _key, value: jsonEncode(data.toJson()));

  @override
  Future<void> clear() => _storage.delete(key: _key);
}

class MemoryCredentialStore implements CredentialStore {
  WalletData? data;

  @override
  Future<WalletData?> read() async => data;
  @override
  Future<void> write(WalletData value) async => data = value;
  @override
  Future<void> clear() async => data = null;
}

final credentialStoreProvider = Provider<CredentialStore>(
  (ref) => const SecureCredentialStore(),
);

/// The wallet's clock, replaced in tests.
final clockProvider = Provider<Clock>((ref) => const SystemClock());
