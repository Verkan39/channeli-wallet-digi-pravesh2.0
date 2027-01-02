import 'dart:convert';

import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:channeli_wallet/auth/session.dart';
import 'package:channeli_wallet/auth/sign_in.dart';
import 'package:channeli_wallet/credentials/credential_store.dart';
import 'package:channeli_wallet/keys/key_encoding.dart';
import 'package:crypto/crypto.dart';

import 'fake_android.dart';
import 'test_issuer.dart';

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

class _Issued {
  _Issued(this.info, this.sdJwt);
  final CredentialInfo info;
  final String sdJwt;
  bool revoked = false;
}

/// The issuer API as backend/API.md describes it, in memory, including the
/// sync rules: issue a slot's credential when there is no usable one, when
/// the wallet lacks it, or in its last 7 days; discard what is not usable.
class FakeIssuerApi implements IssuerApi {
  FakeIssuerApi(this.browser, this.clock);
  final FakeBrowser browser;
  final FixedClock clock;

  /// Slot → (credential type, claims) the person currently qualifies for.
  final eligible = <String, (String, Map<String, Object?>)>{
    'student': ('student', aaravStudent),
    'residence': ('residence', aaravResidence),
  };
  Duration lifetime = const Duration(days: 30);

  /// The public key credentials are bound to: the last enrolled key.
  Map<String, Object?>? holderJwk;

  /// Thrown by every sync (offline, server trouble).
  Exception? syncFailure;

  /// Changes each issued credential before sending it (tampering tests).
  String Function(String sdJwt)? tamper;
  Exception? jwksFailure;
  int jwksCalls = 0;
  final heldSeen = <List<String>>[];
  final _issued = <String, _Issued>{};
  var _jtiCounter = 0;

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

  /// Fails the code exchange (for example `403 wallet_suspended`).
  ApiException? exchangeFailure;

  @override
  Future<TokenResponse> exchangeCode({
    required String code,
    required String codeVerifier,
    required String redirectUri,
  }) async {
    if (exchangeFailure != null) throw exchangeFailure!;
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
        p['aud'] != TestIssuer.issuer) {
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
    holderJwk = (h['jwk']! as Map).cast();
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

  @override
  Future<SyncResponse> sync(String token, {required List<String> held}) async {
    heldSeen.add(held);
    if (meFailure is SessionEndedException) throw meFailure!;
    if (syncFailure != null) throw syncFailure!;
    final now = clock.now();
    final fresh = <IssuedCredential>[];
    eligible.forEach((slot, value) {
      final current = _issued[slot];
      final usable =
          current != null &&
          !current.revoked &&
          current.info.expiresAt.isAfter(now);
      final renew =
          usable &&
          current.info.expiresAt.difference(now) <= const Duration(days: 7);
      if (!usable || !held.contains(current.info.jti) || renew) {
        final issued = _issue(slot, value.$1, value.$2, now);
        _issued[slot] = issued;
        fresh.add(
          IssuedCredential(
            issued.info,
            tamper?.call(issued.sdJwt) ?? issued.sdJwt,
          ),
        );
      }
    });
    for (final entry in _issued.entries) {
      if (!eligible.containsKey(entry.key)) entry.value.revoked = true;
    }
    final active = [
      for (final i in _issued.values)
        if (!i.revoked && i.info.expiresAt.isAfter(now)) i.info,
    ];
    final usableIds = {for (final a in active) a.jti};
    return SyncResponse(
      credentials: fresh,
      delete: [
        for (final jti in held)
          if (!usableIds.contains(jti)) jti,
      ],
      active: active,
      signInRequired: signInRequired,
    );
  }

  /// An admin revokes the slot's credential.
  void revoke(String slot) => _issued[slot]!.revoked = true;

  _Issued _issue(
    String slot,
    String type,
    Map<String, Object?> claims,
    DateTime now,
  ) {
    final jti = 'jti-${++_jtiCounter}';
    final issuedAt = DateTime.fromMillisecondsSinceEpoch(
      now.millisecondsSinceEpoch ~/ 1000 * 1000,
      isUtc: true,
    );
    final expiresAt = issuedAt.add(lifetime);
    return _Issued(
      CredentialInfo(
        slot: slot,
        credentialType: type,
        jti: jti,
        issuedAt: issuedAt,
        expiresAt: expiresAt,
        status: 'valid',
      ),
      TestIssuer.issue(
        holderJwk: holderJwk!,
        claims: claims,
        jti: jti,
        issuedAt: issuedAt,
        expiresAt: expiresAt,
        statusIndex: _jtiCounter,
      ),
    );
  }

  @override
  Future<List<Map<String, Object?>>> jwks() async {
    jwksCalls++;
    if (jwksFailure != null) throw jwksFailure!;
    return [TestIssuer.publicJwk];
  }

  static Map<String, Object?> _json(String part) => (jsonDecode(
    utf8.decode(base64Url.decode(base64Url.normalize(part))),
  ) as Map).cast();
}

/// Browser, API, Keystore, stores and clock of one test.
class TestBackend {
  TestBackend({FakeAndroid? android}) : android = android ?? FakeAndroid();
  final FakeAndroid android;
  // Local time, so "Updated today, 09:42" reads the same in every time zone.
  final clock = FixedClock(DateTime(2027, 1, 10, 9, 42));
  final browser = FakeBrowser();
  late final api = FakeIssuerApi(browser, clock);
  final store = MemorySessionStore();
  final credentials = MemoryCredentialStore();
}
