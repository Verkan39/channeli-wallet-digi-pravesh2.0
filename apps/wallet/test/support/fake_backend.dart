import 'dart:convert';

import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:channeli_wallet/auth/session.dart';
import 'package:channeli_wallet/auth/sign_in.dart';
import 'package:channeli_wallet/keys/key_encoding.dart';
import 'package:crypto/crypto.dart';

/// Stands in for the system browser: plays the backend's sign-in and returns
/// the `ciwallet://` redirect, like a person finishing sign-in on Channel i.
class FakeBrowser implements BrowserAuth {
  String? lastChallenge;
  Uri? lastUrl;
  int opened = 0;

  /// Replaces the normal redirect (for tampered or cancelled sign-ins).
  Uri Function(Uri start)? respond;
  SignInException? fail;

  static const code = 'ciw_c_test';

  @override
  Future<Uri> authenticate(Uri url, {required String callbackScheme}) async {
    opened++;
    lastUrl = url;
    if (fail != null) throw fail!;
    lastChallenge = url.queryParameters['code_challenge'];
    if (respond != null) return respond!(url);
    return Uri.parse(url.queryParameters['redirect_uri']!).replace(
      queryParameters: {'code': code, 'state': url.queryParameters['state']},
    );
  }
}

/// The issuer API as backend/API.md describes it, in memory.
class FakeIssuerApi implements IssuerApi {
  FakeIssuerApi(this.browser);
  final FakeBrowser browser;

  String name = 'Aarav Sharma';
  String subject = 'ciw-demo-aarav';
  bool signInRequired = false;
  ActiveDevice? otherDevice;
  int nextDeviceId = 7;

  /// Thrown by the next enrol, once each.
  final enrolFailures = <Exception>[];

  /// Thrown by every `/api/me` (for ended sessions).
  Exception? meFailure;

  final enrolments = <Map<String, Object?>>[];
  final loggedOut = <String>[];
  int tokensIssued = 0;
  String? _nonce;

  /// Public keys (`x`) of every enrolled key: each can be enrolled once.
  final _enrolledKeys = <String>{};

  @override
  Future<TokenResponse> exchangeCode({
    required String code,
    required String codeVerifier,
    required String redirectUri,
  }) async {
    final challenge = b64Url(sha256.convert(ascii.encode(codeVerifier)).bytes);
    if (code != FakeBrowser.code || challenge != browser.lastChallenge) {
      throw const ApiException(400, 'invalid_grant', 'bad code or verifier');
    }
    tokensIssued++;
    return TokenResponse(accessToken: 'ciw_s_$tokensIssued', subject: subject);
  }

  @override
  Future<String> challenge(String token) async =>
      _nonce = 'n' * 42 + '$tokensIssued';

  @override
  Future<EnrolResult> enrol(
    String token, {
    required String proof,
    List<String>? attestationChain,
    bool replaceExisting = false,
  }) async {
    if (enrolFailures.isNotEmpty) throw enrolFailures.removeAt(0);
    final [header, payload, _] = proof.split('.');
    final h = _json(header);
    final p = _json(payload);
    if (h['typ'] != 'enrol+jwt' ||
        p['nonce'] != _nonce ||
        p['aud'] != 'http://localhost:8000') {
      throw const ApiException(400, 'invalid_enrolment_proof', 'bad proof');
    }
    _nonce = null;
    final x = (h['jwk']! as Map)['x']! as String;
    final relink = _enrolledKeys.contains(x);
    if (!relink && otherDevice != null && !replaceExisting) {
      throw ApiException(409, 'device_already_enrolled', '', {
        'active_device': {
          'id': otherDevice!.id,
          'platform': 'android',
          'registered_at': '2026-12-12T10:00:00Z',
        },
      });
    }
    enrolments.add({
      'x': x,
      'chain': attestationChain,
      'replace': replaceExisting,
      'relink': relink,
    });
    _enrolledKeys.add(x);
    otherDevice = null;
    return EnrolResult(
      deviceId: relink ? nextDeviceId - 1 : nextDeviceId++,
      created: !relink,
      securityLevel: 'trusted_environment',
      attestationVerified: attestationChain != null,
    );
  }

  @override
  Future<Me> me(String token) async {
    if (meFailure != null) throw meFailure!;
    return Me(
      subject: subject,
      name: name,
      account: '24123001',
      otherDevice: otherDevice,
      signInRequired: signInRequired,
    );
  }

  @override
  Future<void> logout(String token) async => loggedOut.add(token);

  static Map<String, Object?> _json(String part) => (jsonDecode(
    utf8.decode(base64Url.decode(base64Url.normalize(part))),
  ) as Map).cast();
}

/// Browser, API and session store of one test.
class TestBackend {
  final browser = FakeBrowser();
  late final api = FakeIssuerApi(browser);
  final store = MemorySessionStore();
}
