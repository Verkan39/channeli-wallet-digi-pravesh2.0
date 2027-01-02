import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';

import '../api/issuer_api.dart';
import '../config/app_config.dart';
import 'pkce.dart';
import 'session.dart';

/// Opens a URL in the system browser (Custom Tabs, never a WebView) and
/// returns the `ciwallet://…` URL the sign-in finally redirects to.
abstract interface class BrowserAuth {
  Future<Uri> authenticate(Uri url, {required String callbackScheme});
}

class CustomTabsBrowserAuth implements BrowserAuth {
  const CustomTabsBrowserAuth();

  @override
  Future<Uri> authenticate(Uri url, {required String callbackScheme}) async {
    try {
      final result = await FlutterWebAuth2.authenticate(
        url: url.toString(),
        callbackUrlScheme: callbackScheme,
        // Share Chrome's cookies, so someone already signed in to Channel i
        // in Chrome does not have to type their password again.
        options: const FlutterWebAuth2Options(preferEphemeral: false),
      );
      return Uri.parse(result);
    } on PlatformException catch (e) {
      if (e.code == 'CANCELED') {
        throw const SignInException(SignInProblem.cancelled);
      }
      throw SignInException(SignInProblem.browserFailed, e.message);
    }
  }
}

enum SignInProblem {
  cancelled('Sign-in was cancelled.'),
  browserFailed('Could not open the browser for sign-in. Try again.'),
  badRedirect('Sign-in did not finish properly. Try again.'),
  expired('Sign-in took too long. Try again.'),
  offline(
    'Can’t reach the Channel i Wallet server. Check your internet connection.',
  ),
  server(
    'The Channel i Wallet server had a problem. Try again in a few minutes.',
  );

  const SignInProblem(this.message);
  final String message;
}

class SignInException implements Exception {
  const SignInException(this.problem, [this.detail]);
  final SignInProblem problem;

  /// Technical detail for logs only.
  final String? detail;

  @override
  String toString() => 'SignInException(${problem.name}: $detail)';
}

/// Sign-in with the issuer backend: system browser + PKCE, then the one-time
/// code is exchanged for a session. The backend decides how the person is
/// identified (Channel i OAuth, or the seeded picker in development).
class SignInService {
  const SignInService({
    required this.config,
    required this.api,
    required this.browser,
    required this.store,
  });

  final AppConfig config;
  final IssuerApi api;
  final BrowserAuth browser;
  final SessionStore store;

  Future<Session> signIn() async {
    final pkce = Pkce.generate();
    final state = randomToken(16);
    final start = config.backendUrl
        .resolve('/auth/wallet/start')
        .replace(
          queryParameters: {
            'code_challenge': pkce.challenge,
            'code_challenge_method': 'S256',
            'redirect_uri': AppConfig.redirectUri,
            'state': state,
          },
        );
    final result = await browser.authenticate(
      start,
      callbackScheme: 'ciwallet',
    );
    final code = _codeFrom(result, state);
    try {
      final token = await api.exchangeCode(
        code: code,
        codeVerifier: pkce.verifier,
        redirectUri: AppConfig.redirectUri,
      );
      final session = Session(token: token.accessToken, subject: token.subject);
      await store.write(session);
      return session;
    } on ApiException catch (e) {
      throw SignInException(
        e.code == 'invalid_grant'
            ? SignInProblem.expired
            : SignInProblem.server,
        e.code,
      );
    } on NetworkException catch (e) {
      throw SignInException(SignInProblem.offline, '$e');
    }
  }

  /// Accepts only `ciwallet://auth/callback?code=…&state=<ours>`.
  static String _codeFrom(Uri result, String state) {
    final expected = Uri.parse(AppConfig.redirectUri);
    final params = result.queryParameters;
    final code = params['code'];
    if (result.scheme != expected.scheme ||
        result.host != expected.host ||
        result.path != expected.path ||
        params['state'] != state ||
        code == null ||
        code.isEmpty) {
      throw SignInException(
        SignInProblem.badRedirect,
        result.replace(query: '').toString(),
      );
    }
    return code;
  }
}

final browserAuthProvider = Provider<BrowserAuth>(
  (ref) => const CustomTabsBrowserAuth(),
);

final signInServiceProvider = Provider<SignInService>(
  (ref) => SignInService(
    config: ref.watch(appConfigProvider),
    api: ref.watch(issuerApiProvider),
    browser: ref.watch(browserAuthProvider),
    store: ref.watch(sessionStoreProvider),
  ),
);
