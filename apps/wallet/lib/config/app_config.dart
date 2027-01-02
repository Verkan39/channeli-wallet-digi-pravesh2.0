import 'package:flutter/services.dart' show appFlavor;
import 'package:flutter_riverpod/flutter_riverpod.dart';

/// Which backend and package ID the build is for. Matches the Android
/// product flavours (`--flavor stage` / `--flavor prod`).
enum Flavor { stage, prod }

/// Build-time settings. Values come from `--dart-define`, with stage defaults
/// that work against a backend on this computer (phone reaches it through
/// `adb reverse tcp:8000 tcp:8000`).
///
/// * `BACKEND_URL`: issuer API base, e.g. `https://wallet.channeli.in`.
/// * `ISSUER_ID`: the issuer's identifier, the audience of enrolment proofs.
///   Must equal the backend's `ISSUER_ID`. Defaults to `BACKEND_URL`.
/// * `VERIFIER_AUDIENCE`: the Digi Pravesh verifier identifier placed in each
///   presentation's `aud`. Shared with the verifier build.
/// * `QR_REFRESH_SECONDS`: how often the presentation QR is replaced.
class AppConfig {
  const AppConfig({
    required this.flavor,
    required this.backendUrl,
    required this.issuerId,
    required this.verifierAudience,
    required this.qrRefresh,
  });

  final Flavor flavor;
  final Uri backendUrl;
  final String issuerId;
  final String verifierAudience;
  final Duration qrRefresh;

  bool get isStage => flavor == Flavor.stage;

  /// Where the system browser returns after Channel i sign-in. Must be listed
  /// in the backend's `WALLET_REDIRECT_URIS`.
  static const redirectUri = 'ciwallet://auth/callback';

  static const _backendUrl = String.fromEnvironment('BACKEND_URL');
  static const _issuerId = String.fromEnvironment('ISSUER_ID');
  static const _audience = String.fromEnvironment(
    'VERIFIER_AUDIENCE',
    defaultValue: 'digipravesh://verifier',
  );
  static const _qrSeconds = int.fromEnvironment(
    'QR_REFRESH_SECONDS',
    defaultValue: 30,
  );

  /// Reads the running build's flavour and `--dart-define` values.
  factory AppConfig.fromEnvironment() => AppConfig.resolve(
    flavorName: appFlavor,
    backendUrl: _backendUrl,
    issuerId: _issuerId,
    verifierAudience: _audience,
    qrRefreshSeconds: _qrSeconds,
  );

  /// Validates raw values. Separate from [AppConfig.fromEnvironment] so tests
  /// can check every rule without rebuilding with different defines.
  factory AppConfig.resolve({
    required String? flavorName,
    required String backendUrl,
    required String issuerId,
    required String verifierAudience,
    required int qrRefreshSeconds,
  }) {
    final flavor = switch (flavorName) {
      'prod' => Flavor.prod,
      // `flutter test` and plain `flutter run` have no flavour: treat as stage.
      'stage' || null => Flavor.stage,
      _ => throw ConfigError('Unknown flavour "$flavorName".'),
    };

    final rawUrl = backendUrl.isNotEmpty
        ? backendUrl
        : switch (flavor) {
            Flavor.stage => 'http://localhost:8000',
            Flavor.prod => throw const ConfigError(
              'Production builds need --dart-define=BACKEND_URL=https://...',
            ),
          };
    final url = Uri.tryParse(rawUrl);
    if (url == null || !url.hasAuthority || url.hasQuery || url.hasFragment) {
      throw ConfigError('BACKEND_URL "$rawUrl" is not a base URL.');
    }
    if (url.scheme != 'https' && !(flavor == Flavor.stage && _isLocal(url))) {
      throw ConfigError(
        'BACKEND_URL must use HTTPS (plain HTTP is allowed only to this '
        'computer in stage builds): "$rawUrl".',
      );
    }
    if (verifierAudience.isEmpty) {
      throw const ConfigError('VERIFIER_AUDIENCE must not be empty.');
    }
    if (qrRefreshSeconds < 5 || qrRefreshSeconds > 30) {
      // The verifier accepts proofs up to 30 s old; longer would let a
      // still-displayed code expire at the gate.
      throw ConfigError(
        'QR_REFRESH_SECONDS must be 5–30, got $qrRefreshSeconds.',
      );
    }
    return AppConfig(
      flavor: flavor,
      backendUrl: url,
      issuerId: issuerId.isNotEmpty ? issuerId : _withoutTrailingSlash(rawUrl),
      verifierAudience: verifierAudience,
      qrRefresh: Duration(seconds: qrRefreshSeconds),
    );
  }

  static bool _isLocal(Uri url) =>
      url.scheme == 'http' &&
      const {'localhost', '127.0.0.1', '10.0.2.2'}.contains(url.host);

  static String _withoutTrailingSlash(String s) =>
      s.endsWith('/') ? s.substring(0, s.length - 1) : s;
}

/// A build was made with settings the app refuses to run with.
class ConfigError implements Exception {
  const ConfigError(this.message);
  final String message;

  @override
  String toString() => 'ConfigError: $message';
}

/// Provided once at start-up in `main.dart`.
final appConfigProvider = Provider<AppConfig>(
  (ref) => throw UnimplementedError('appConfigProvider must be overridden'),
);
