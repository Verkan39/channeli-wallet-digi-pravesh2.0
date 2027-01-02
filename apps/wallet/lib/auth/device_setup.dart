import 'dart:convert';

import 'package:credential_core/credential_core.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../api/issuer_api.dart';
import '../config/app_config.dart';
import '../keys/holder_key.dart';
import 'session.dart';

/// Progress shown on the set-up screen (screen 2).
enum SetUpStep { checking, creatingKey, confirming, registering, done }

enum SetUpProblem {
  /// Another phone holds the wallet; ask before moving it ([otherDevice]).
  otherPhone,

  /// Moving the wallet needs a sign-in from the last 10 minutes.
  freshSignInRequired,

  /// The wallet moved within the last 24 hours ([retryAfter]).
  tooSoon,

  /// The server refused this phone's key protection.
  attestationRefused,

  /// The device key failed ([keyError] has the message).
  key,
  offline,
  server,
}

class SetUpException implements Exception {
  const SetUpException(
    this.problem, {
    this.otherDevice,
    this.retryAfter,
    this.keyError,
    this.detail,
  });

  final SetUpProblem problem;
  final ActiveDevice? otherDevice;
  final DateTime? retryAfter;
  final HolderKeyError? keyError;

  /// For logs only.
  final String? detail;

  @override
  String toString() => 'SetUpException(${problem.name}: $detail)';
}

/// Text of Android's fingerprint / PIN sheet during set-up. Only the title
/// and subtitle are ours; Android draws the rest.
const setUpPrompt = SignPrompt(
  title: 'Set up Channel i Wallet',
  subtitle: 'Confirm it’s you to link this phone',
);

/// Links this phone's device key to the current session (backend/API.md,
/// "Device enrolment"):
///
/// - a key this phone enrolled before is re-linked (one fingerprint);
/// - otherwise a new Keystore key is made for the server's challenge and
///   enrolled with its attestation chain.
///
/// Before a new key is made, it checks whether another phone holds the
/// wallet, so the user is asked before touching the sensor.
class DeviceSetup {
  const DeviceSetup({
    required this.config,
    required this.api,
    required this.keys,
    required this.store,
  });

  final AppConfig config;
  final IssuerApi api;
  final HolderKeyStore keys;
  final SessionStore store;

  /// Returns the enrolled device ID. [replaceExisting] moves the wallet here
  /// from another phone; pass it only after the user agreed.
  Future<int> run(
    Session session, {
    bool replaceExisting = false,
    void Function(SetUpStep step)? onStep,
  }) async {
    void step(SetUpStep s) => onStep?.call(s);
    try {
      step(SetUpStep.checking);
      final relinked = await _relinkExistingKey(session, onStep: step);
      if (relinked != null) return await _done(relinked, step);

      if (!replaceExisting) {
        final other = (await api.me(session.token)).otherDevice;
        if (other != null) {
          throw SetUpException(SetUpProblem.otherPhone, otherDevice: other);
        }
      }

      final nonce = await api.challenge(session.token);
      step(SetUpStep.creatingKey);
      await createWalletKey(keys, attestationChallenge: ascii.encode(nonce));
      step(SetUpStep.confirming);
      final proof = await _proof(nonce);
      final chain = [
        for (final cert in await keys.attestationChain(walletKeyAlias))
          base64.encode(cert),
      ];
      step(SetUpStep.registering);
      final result = await api.enrol(
        session.token,
        proof: proof,
        attestationChain: chain,
        replaceExisting: replaceExisting,
      );
      return await _done(result.deviceId, step);
    } on HolderKeyException catch (e) {
      throw SetUpException(
        SetUpProblem.key,
        keyError: e.error,
        detail: e.detail,
      );
    } on ApiException catch (e) {
      throw _fromApi(e);
    } on NetworkException catch (e) {
      throw SetUpException(SetUpProblem.offline, detail: '$e');
    }
  }

  Future<int> _done(int deviceId, void Function(SetUpStep) step) async {
    await store.writeDeviceId(deviceId);
    step(SetUpStep.done);
    return deviceId;
  }

  /// Re-links the key this phone enrolled earlier. Returns null when there is
  /// none that can still be used, after deleting any leftover key.
  Future<int?> _relinkExistingKey(
    Session session, {
    required void Function(SetUpStep) onStep,
  }) async {
    final hasKey = await keys.hasKey(walletKeyAlias);
    final enrolledId = await store.readDeviceId();
    if (!hasKey || enrolledId == null) {
      // A key without a record never finished enrolling: it must not be sent
      // without attestation, so start over.
      if (hasKey) await keys.deleteKey(walletKeyAlias);
      await store.clearDeviceId();
      return null;
    }
    try {
      final nonce = await api.challenge(session.token);
      onStep(SetUpStep.confirming);
      final proof = await _proof(nonce);
      onStep(SetUpStep.registering);
      return (await api.enrol(session.token, proof: proof)).deviceId;
    } on HolderKeyException catch (e) {
      if (e.error != HolderKeyError.keyInvalidated &&
          e.error != HolderKeyError.keyMissing) {
        rethrow;
      }
    } on ApiException catch (e) {
      // The key was revoked (wallet moved away, or removed by an admin): it
      // can never be enrolled again.
      if (e.code != 'key_already_registered') rethrow;
    }
    await keys.deleteKey(walletKeyAlias);
    await store.clearDeviceId();
    onStep(SetUpStep.checking);
    return null;
  }

  Future<String> _proof(String nonce) async {
    final signer = await DeviceHolderKeySigner.open(keys)
      ..prompt = setUpPrompt;
    return EnrolmentProofBuilder(signer: signer)
        .build(audience: config.issuerId, nonce: nonce);
  }

  static SetUpException _fromApi(ApiException e) => switch (e.code) {
    'device_already_enrolled' => SetUpException(
      SetUpProblem.otherPhone,
      otherDevice: e.body['active_device'] is Map
          ? ActiveDevice.fromJson((e.body['active_device']! as Map).cast())
          : null,
    ),
    'fresh_sign_in_required' => const SetUpException(
      SetUpProblem.freshSignInRequired,
    ),
    'device_change_too_soon' => SetUpException(
      SetUpProblem.tooSoon,
      retryAfter: DateTime.tryParse(e.body['retry_after'] as String? ?? '')
          ?.toLocal(),
    ),
    'attestation_insufficient' => SetUpException(
      SetUpProblem.attestationRefused,
      detail: '${e.body['problems']}',
    ),
    _ => SetUpException(SetUpProblem.server, detail: '${e.status} ${e.code}'),
  };
}

final deviceSetupProvider = Provider<DeviceSetup>(
  (ref) => DeviceSetup(
    config: ref.watch(appConfigProvider),
    api: ref.watch(issuerApiProvider),
    keys: ref.watch(holderKeyStoreProvider),
    store: ref.watch(sessionStoreProvider),
  ),
);
