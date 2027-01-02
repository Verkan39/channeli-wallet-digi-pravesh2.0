import 'dart:convert';

import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:channeli_wallet/auth/session.dart';
import 'package:channeli_wallet/credentials/credential_store.dart';
import 'package:channeli_wallet/credentials/credential_sync.dart';
import 'package:channeli_wallet/keys/holder_key.dart';
import 'package:credential_core/credential_core.dart';
import 'package:flutter_test/flutter_test.dart';

import 'navigation_test.dart' show stage;
import 'support/fake_backend.dart';
import 'support/p256.dart';
import 'support/test_issuer.dart';

const session = Session(token: 't', subject: 'ciw-demo-aarav', linked: true);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late TestBackend b;
  late CredentialSync sync;

  setUp(() {
    b = TestBackend();
    b.android.hasKey = true;
    b.api.holderJwk = b.android.key.publicJwk;
    sync = CredentialSync(
      config: stage,
      api: b.api,
      keys: const AndroidHolderKeyStore(),
      clock: b.clock,
    );
  });

  Future<WalletData> run([WalletData? stored]) async =>
      (await sync.run(session, stored)).data;

  StoredCredential card(WalletData d, String slot) =>
      d.cards.singleWhere((c) => c.slot == slot);

  test('first sync: verified cards stored in order, keys cached', () async {
    final data = await run();

    expect(b.api.heldSeen.single, isEmpty);
    expect(data.cards.map((c) => c.slot), ['student', 'residence']);
    final student = card(data, 'student');
    expect(student.type, CredentialType.student);
    expect(student.claims, aaravStudent);
    expect(student.held, isTrue);
    expect(student.status(b.clock.now()), CredentialDisplayStatus.valid);
    expect(data.lastSync, b.clock.now());
    expect(data.failingSince, isNull);
    expect(data.issuerKeys.single['kid'], TestIssuer.publicJwk['kid']);
    expect(b.api.jwksCalls, 1);
  });

  test('later syncs send what is held and change nothing', () async {
    final first = await run();
    b.clock.advance(const Duration(days: 2));
    final second = await run(first);

    expect(b.api.heldSeen.last, [
      card(first, 'student').jti,
      card(first, 'residence').jti,
    ]);
    expect(second.cards.map((c) => c.jti), first.cards.map((c) => c.jti));
    expect(second.lastSync, b.clock.now());
    expect(b.api.jwksCalls, 1, reason: 'keys come from the cache');
  });

  test('renewal in the last 7 days replaces the card', () async {
    final first = await run();
    b.clock.advance(const Duration(days: 24));
    final renewed = await run(first);

    final old = card(first, 'student');
    final fresh = card(renewed, 'student');
    expect(fresh.jti, isNot(old.jti));
    expect(fresh.expiresAt.isAfter(old.expiresAt), isTrue);
    expect(fresh.held, isTrue);
  });

  test('a card missing from the phone is sent again', () async {
    final first = await run();
    final lost = first.copyWith(cards: [card(first, 'student')]);
    final repaired = await run(lost);
    expect(repaired.cards.map((c) => c.slot), ['student', 'residence']);
    expect(card(repaired, 'residence').held, isTrue);
  });

  test(
    'losing eligibility keeps a Revoked card that can no longer be shared',
    () async {
      final first = await run();
      b.api.eligible.remove('residence');
      final after = await run(first);

      final residence = card(after, 'residence');
      expect(residence.status(b.clock.now()), CredentialDisplayStatus.revoked);
      expect(residence.held, isFalse);
      expect(residence.claims, aaravResidence, reason: 'still shown greyed');

      await run(after);
      expect(b.api.heldSeen.last, [
        card(after, 'student').jti,
      ], reason: 'a discarded card is never sent as held');
    },
  );

  test('a credential revoked by an admin is replaced at once', () async {
    final first = await run();
    b.api.revoke('student');
    final after = await run(first);
    final student = card(after, 'student');
    expect(student.jti, isNot(card(first, 'student').jti));
    expect(student.status(b.clock.now()), CredentialDisplayStatus.valid);
  });

  test('a tampered credential is rejected and not stored', () async {
    b.api.tamper = (sdJwt) {
      // Swap the first disclosure for one the issuer never signed.
      final parts = sdJwt.split('~');
      final forged = base64Url
          .encode(utf8.encode(jsonEncode(['c2FsdA', 'room_number', 'Z-999'])))
          .replaceAll('=', '');
      parts[1] = forged;
      return parts.join('~');
    };
    final result = await sync.run(session, null);
    expect(result.rejected, 2);
    expect(result.data.cards, isEmpty);
  });

  test('a credential bound to another key is rejected', () async {
    b.api.holderJwk = TestP256Key().publicJwk;
    final result = await sync.run(session, null);
    expect(result.rejected, 2);
    expect(result.data.cards, isEmpty);
  });

  test(
    'a new issuer key is fetched once when the cached one is unknown',
    () async {
      final stale = WalletData(
        subject: session.subject,
        issuerKeys: [
          {...TestP256Key().publicJwk, 'kid': 'old-key', 'alg': 'ES256'},
        ],
      );
      final result = await sync.run(session, stale);
      expect(result.rejected, 0);
      expect(result.data.cards, hasLength(2));
      expect(b.api.jwksCalls, 1);
      expect(result.data.issuerKeys.single['kid'], TestIssuer.publicJwk['kid']);
    },
  );

  test(
    'a phone clock an hour behind still accepts fresh credentials',
    () async {
      final behind = CredentialSync(
        config: stage,
        api: b.api,
        keys: const AndroidHolderKeyStore(),
        clock: FixedClock(b.clock.now().subtract(const Duration(hours: 1))),
      );
      final result = await behind.run(session, null);
      expect(result.rejected, 0);
    },
  );

  test('failures are typed and change nothing', () async {
    b.api.syncFailure = const NetworkException('offline');
    await expectLater(
      sync.run(session, null),
      throwsA(
        isA<SyncFailed>().having(
          (e) => e.problem,
          'problem',
          SyncProblem.offline,
        ),
      ),
    );
    b.api.syncFailure = const ApiException(503, 'data_source_unavailable', '');
    await expectLater(
      sync.run(session, null),
      throwsA(
        isA<SyncFailed>().having(
          (e) => e.problem,
          'problem',
          SyncProblem.offline,
        ),
      ),
    );
    b.api.syncFailure = const ApiException(409, 'device_not_enrolled', '');
    await expectLater(
      sync.run(session, null),
      throwsA(
        isA<SyncFailed>().having(
          (e) => e.problem,
          'problem',
          SyncProblem.notLinked,
        ),
      ),
    );
  });

  test(
    'no issuer keys reachable: nothing is stored, it retries next time',
    () async {
      b.api.jwksFailure = const NetworkException('offline');
      await expectLater(
        sync.run(session, null),
        throwsA(
          isA<SyncFailed>().having(
            (e) => e.problem,
            'problem',
            SyncProblem.offline,
          ),
        ),
      );
      b.api.jwksFailure = null;
      expect((await run()).cards, hasLength(2));
    },
  );

  test('another person’s stored cards are never reused', () async {
    final mine = await run();
    final other = WalletData(subject: 'someone-else', cards: mine.cards);
    await run(other);
    expect(b.api.heldSeen.last, isEmpty);
  });

  test('sign_in_required from the server is passed on', () async {
    b.api.signInRequired = true;
    expect((await sync.run(session, null)).signInRequired, isTrue);
  });

  group('credentials issued by the Python backend (test-vectors/backend)', () {
    final metadata = readVectorJson('backend/metadata.json');
    final aarav = (metadata['people']! as List).cast<Map>().firstWhere(
      (p) => p['subject'] == 'ciw-demo-aarav',
    );
    final vectors = (aarav['credentials']! as List).cast<Map>();

    test('verify and store with the expected claims', () async {
      final api = _VectorApi([
        for (final v in vectors)
          IssuedCredential(
            CredentialInfo(
              slot: v['slot']! as String,
              credentialType: v['credential_type']! as String,
              jti: v['jti']! as String,
              issuedAt: DateTime.utc(2026, 12, 20),
              expiresAt: DateTime.utc(2027, 1, 19),
              status: 'valid',
            ),
            readVectorText(v['file']! as String),
          ),
      ]);
      final backendSync = CredentialSync(
        config: stage,
        api: api,
        keys: _VectorDeviceKey(),
        clock: FixedClock(
          DateTime.parse(metadata['verification_time']! as String),
        ),
      );

      final result = await backendSync.run(session, null);

      expect(result.rejected, 0);
      for (final v in vectors) {
        final stored = result.data.cards.singleWhere(
          (c) => c.slot == v['slot'],
        );
        expect(stored.jti, v['jti']);
        expect(stored.claims, v['claims']);
      }
    });
  });
}

/// Serves the backend's vector credentials.
class _VectorApi implements IssuerApi {
  _VectorApi(this.credentials);
  final List<IssuedCredential> credentials;

  @override
  Future<SyncResponse> sync(String token, {required List<String> held}) async =>
      SyncResponse(
        credentials: credentials,
        delete: const [],
        active: [for (final c in credentials) c.info],
      );

  @override
  Future<List<Map<String, Object?>>> jwks() async => [TestIssuer.publicJwk];

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// The test device key the backend's vector credentials are bound to.
class _VectorDeviceKey implements HolderKeyStore {
  @override
  Future<Map<String, Object?>> publicJwk(String alias) async =>
      readVectorJson('keys/device_public_jwk.json');

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
