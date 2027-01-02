import 'package:credential_core/credential_core.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'key_encoding.dart';

/// Alias of the wallet's device key in the Android Keystore.
const String walletKeyAlias = 'channeli_wallet_holder_key_v1';

/// Where the Keystore keeps a key, weakest to strongest.
enum KeySecurityLevel {
  software,
  trustedEnvironment,
  strongbox,
  unknown;

  static KeySecurityLevel parse(String? value) => switch (value) {
    'strongbox' => strongbox,
    'trusted_environment' => trustedEnvironment,
    'software' => software,
    _ => unknown,
  };

  /// Kept in secure hardware, as the wallet requires.
  bool get isHardware => this == strongbox || this == trustedEnvironment;

  String get label => switch (this) {
    strongbox => 'StrongBox (separate security chip)',
    trustedEnvironment => 'Hardware-backed (TEE)',
    software => 'Software only',
    unknown => 'Unknown',
  };
}

/// What went wrong with the device key, each with a message for the user.
enum HolderKeyError {
  noScreenLock(
    'Set a screen lock (PIN, pattern or password) on this phone first. '
    'The wallet uses it to protect your credentials.',
  ),
  cancelled('Cancelled. Nothing was shared.'),
  lockedOut(
    'Too many attempts. Unlock your phone with your PIN, then try again.',
  ),
  keyInvalidated(
    'Your screen lock changed, so this wallet key no longer works. '
    'Sign in again to set up the wallet.',
  ),
  keyMissing('This wallet has no key yet. Sign in again to set it up.'),
  authUnavailable(
    'Fingerprint and PIN are not available right now. Try again.',
  ),
  notHardwareBacked(
    'This phone cannot keep the wallet key in secure hardware, '
    'so the wallet cannot run on it.',
  ),
  keyGenerationFailed('The phone could not create a wallet key. Try again.'),
  badKeyData('The phone returned an unexpected key. Try again.'),
  failed('Something went wrong with the wallet key. Try again.');

  const HolderKeyError(this.message);
  final String message;

  static HolderKeyError fromCode(String code) => switch (code) {
    'no_screen_lock' => noScreenLock,
    'cancelled' => cancelled,
    'locked_out' => lockedOut,
    'key_invalidated' => keyInvalidated,
    'key_missing' => keyMissing,
    'auth_unavailable' => authUnavailable,
    'not_hardware_backed' => notHardwareBacked,
    'key_generation_failed' => keyGenerationFailed,
    _ => failed,
  };
}

class HolderKeyException implements Exception {
  const HolderKeyException(this.error, [this.detail]);
  final HolderKeyError error;

  /// Technical detail for logs; never shown to the user.
  final String? detail;

  @override
  String toString() => 'HolderKeyException(${error.name}: $detail)';
}

/// Whether this phone can hold a wallet key at all.
class DeviceKeySupport {
  const DeviceKeySupport({
    required this.deviceSecure,
    required this.canAuthenticate,
    required this.hasStrongBox,
  });

  /// A PIN, pattern or password is set.
  final bool deviceSecure;

  /// A fingerprint or the screen lock can be used to unlock a key.
  final bool canAuthenticate;
  final bool hasStrongBox;
}

/// Properties Android reports for a key it holds.
class KeyDetails {
  const KeyDetails({
    required this.securityLevel,
    required this.userAuthRequired,
    required this.authTimeoutSeconds,
    required this.invalidatedByNewBiometrics,
  });

  factory KeyDetails.fromMap(Map<Object?, Object?> map) => KeyDetails(
    securityLevel: KeySecurityLevel.parse(map['securityLevel'] as String?),
    userAuthRequired: map['userAuthRequired'] as bool? ?? false,
    authTimeoutSeconds: map['authTimeoutSeconds'] as int? ?? 1 << 30,
    invalidatedByNewBiometrics:
        map['invalidatedByNewBiometrics'] as bool? ?? false,
  );

  final KeySecurityLevel securityLevel;
  final bool userAuthRequired;
  final int authTimeoutSeconds;
  final bool invalidatedByNewBiometrics;

  /// Every signature needs its own fingerprint or PIN. Android reports this
  /// as a validity of 0 seconds (or -1 on some versions), never a window.
  bool get authPerUse => userAuthRequired && authTimeoutSeconds <= 0;
}

/// Text of the system fingerprint / PIN sheet.
class SignPrompt {
  const SignPrompt({required this.title, this.subtitle});
  final String title;
  final String? subtitle;
}

/// Device keys in the phone's Keystore. Signatures come back as JWS `R ‖ S`
/// and public keys as JWKs; the Android encodings never leave this layer.
abstract interface class HolderKeyStore {
  Future<DeviceKeySupport> support();

  /// Creates (or replaces) the key [alias]. With an [attestationChallenge]
  /// Android certifies the key, and that challenge, in [attestationChain].
  ///
  /// [requireUserAuth] is false only for test keys.
  Future<KeyDetails> createKey(
    String alias, {
    Uint8List? attestationChallenge,
    bool requireUserAuth = true,
  });

  Future<bool> hasKey(String alias);
  Future<Map<String, Object?>> publicJwk(String alias);

  /// DER certificates, leaf first, ending at a Google attestation root.
  Future<List<Uint8List>> attestationChain(String alias);
  Future<KeyDetails> details(String alias);

  /// Signs [data] with ES256; shows [prompt] when the key needs the user.
  Future<Uint8List> sign(
    String alias,
    Uint8List data, {
    required SignPrompt prompt,
  });

  Future<void> deleteKey(String alias);
}

/// [HolderKeyStore] backed by the Android Keystore through `HolderKeyChannel`.
class AndroidHolderKeyStore implements HolderKeyStore {
  const AndroidHolderKeyStore([
    this._channel = const MethodChannel('channeli_wallet/holder_key'),
  ]);
  final MethodChannel _channel;

  @override
  Future<DeviceKeySupport> support() async {
    final map = await _call<Map<Object?, Object?>>('status');
    return DeviceKeySupport(
      deviceSecure: map['deviceSecure'] as bool? ?? false,
      canAuthenticate: map['canAuthenticate'] as bool? ?? false,
      hasStrongBox: map['hasStrongBox'] as bool? ?? false,
    );
  }

  @override
  Future<KeyDetails> createKey(
    String alias, {
    Uint8List? attestationChallenge,
    bool requireUserAuth = true,
  }) async => KeyDetails.fromMap(
    await _call<Map<Object?, Object?>>('createKey', {
      'alias': alias,
      'challenge': attestationChallenge,
      'requireAuth': requireUserAuth,
    }),
  );

  @override
  Future<bool> hasKey(String alias) => _call<bool>('hasKey', {'alias': alias});

  @override
  Future<Map<String, Object?>> publicJwk(String alias) async {
    final spki = await _call<Uint8List>('publicKey', {'alias': alias});
    return _decode(() => p256JwkFromSpki(spki));
  }

  @override
  Future<List<Uint8List>> attestationChain(String alias) async {
    final list = await _call<List<Object?>>('attestationChain', {
      'alias': alias,
    });
    return list.cast<Uint8List>();
  }

  @override
  Future<KeyDetails> details(String alias) async => KeyDetails.fromMap(
    await _call<Map<Object?, Object?>>('details', {'alias': alias}),
  );

  @override
  Future<Uint8List> sign(
    String alias,
    Uint8List data, {
    required SignPrompt prompt,
  }) async {
    final der = await _call<Uint8List>('sign', {
      'alias': alias,
      'data': data,
      'title': prompt.title,
      'subtitle': prompt.subtitle,
    });
    return _decode(() => derSignatureToRaw(der));
  }

  @override
  Future<void> deleteKey(String alias) =>
      _call<void>('deleteKey', {'alias': alias});

  Future<T> _call<T>(String method, [Map<String, Object?>? args]) async {
    try {
      return await _channel.invokeMethod<T>(method, args) as T;
    } on PlatformException catch (e) {
      throw HolderKeyException(HolderKeyError.fromCode(e.code), e.message);
    } on MissingPluginException catch (e) {
      throw HolderKeyException(HolderKeyError.failed, e.message);
    }
  }

  T _decode<T>(T Function() convert) {
    try {
      return convert();
    } on KeyEncodingException catch (e) {
      throw HolderKeyException(HolderKeyError.badKeyData, e.message);
    }
  }
}

/// Creates the wallet's device key and refuses phones without secure hardware.
Future<KeyDetails> createWalletKey(
  HolderKeyStore store, {
  required Uint8List attestationChallenge,
  String alias = walletKeyAlias,
}) async {
  final support = await store.support();
  if (!support.deviceSecure) {
    throw const HolderKeyException(HolderKeyError.noScreenLock);
  }
  final details = await store.createKey(
    alias,
    attestationChallenge: attestationChallenge,
  );
  if (!details.securityLevel.isHardware || !details.authPerUse) {
    await store.deleteKey(alias);
    throw HolderKeyException(
      HolderKeyError.notHardwareBacked,
      'level=${details.securityLevel.name} perUse=${details.authPerUse}',
    );
  }
  return details;
}

/// `credential_core`'s [HolderKeySigner] on top of a Keystore key, for the
/// enrolment proof (W3) and Key Binding JWTs (W5).
class DeviceHolderKeySigner implements HolderKeySigner {
  DeviceHolderKeySigner._(this._store, this._alias, this.publicKeyJwk);

  /// Loads the public key once, since [publicKeyJwk] is read synchronously.
  static Future<DeviceHolderKeySigner> open(
    HolderKeyStore store, {
    String alias = walletKeyAlias,
  }) async =>
      DeviceHolderKeySigner._(store, alias, await store.publicJwk(alias));

  final HolderKeyStore _store;
  final String _alias;

  @override
  final Map<String, Object?> publicKeyJwk;

  /// Text of the next fingerprint sheet; set before each signing.
  SignPrompt prompt = const SignPrompt(title: 'Confirm it’s you');

  @override
  String get algorithm => 'ES256';

  @override
  Future<Uint8List> sign(Uint8List signingInput) =>
      _store.sign(_alias, signingInput, prompt: prompt);
}

final holderKeyStoreProvider = Provider<HolderKeyStore>(
  (ref) => const AndroidHolderKeyStore(),
);
