import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:channeli_wallet/auth/auth_controller.dart';
import 'package:channeli_wallet/auth/pkce.dart';
import 'package:channeli_wallet/auth/session.dart';
import 'package:channeli_wallet/auth/sign_in.dart';
import 'package:channeli_wallet/keys/holder_key.dart';
import 'package:channeli_wallet/routing/router.dart';
import 'package:channeli_wallet/routing/routes.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'navigation_test.dart' show pumpApp, tap;
import 'support/fake_android.dart';
import 'support/fake_backend.dart';

String location(ProviderContainer c) =>
    c.read(routerProvider).routerDelegate.currentConfiguration.uri.path;

void main() {
  late FakeAndroid android;
  late TestBackend backend;

  setUp(() {
    android = FakeAndroid();
    backend = TestBackend(android: android);
  });

  Future<ProviderContainer> signedOut(WidgetTester tester) =>
      pumpApp(tester, signedIn: false, backend: backend);

  group('sign-in', () {
    testWidgets(
      'first sign-in: browser, set-up with a new attested key, home',
      (tester) async {
        final c = await signedOut(tester);
        await tap(tester, 'Sign in with Channel i');

        // The backend start URL carries PKCE S256 and our redirect.
        final start = backend.browser.lastUrl!;
        expect(start.path, '/auth/wallet/start');
        expect(start.queryParameters['code_challenge_method'], 'S256');
        expect(
          start.queryParameters['redirect_uri'],
          'ciwallet://auth/callback',
        );
        expect(start.queryParameters['state'], hasLength(22));
        expect(location(c), Routes.setUp);
        expect(find.text('One-time setup'), findsOneWidget);
        expect(find.text('Your wallet is on another phone'), findsNothing);
        expect(
          android.count('createKey'),
          0,
          reason: 'nothing happens before Continue',
        );

        await tap(tester, 'Continue');

        expect(android.count('createKey'), 1);
        final created = android.calls.firstWhere(
          (m) => m.method == 'createKey',
        );
        expect((created.arguments as Map)['requireAuth'], isTrue);
        final sign = android.calls.firstWhere((m) => m.method == 'sign');
        expect((sign.arguments as Map)['title'], 'Set up Channel i Wallet');
        final enrolled = backend.api.enrolments.single;
        expect(enrolled['chain'], hasLength(3));
        expect(enrolled['replace'], isFalse);
        expect(location(c), Routes.wallet);
        expect(find.text('Hello, Aarav'), findsOneWidget);
        expect(backend.store.session!.linked, isTrue);
        expect(backend.store.deviceId, 7);
      },
    );

    testWidgets('a redirect with someone else’s state is refused', (
      tester,
    ) async {
      final c = await signedOut(tester);
      backend.browser.respond = (start) =>
          Uri.parse('ciwallet://auth/callback?code=ciw_c_test&state=forged');
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.badRedirect.message), findsOneWidget);
      expect(backend.api.tokensIssued, 0);
      expect(location(c), Routes.signIn);
    });

    testWidgets('a redirect to another address is refused', (tester) async {
      await signedOut(tester);
      backend.browser.respond = (start) => Uri.parse(
        'ciwallet://evil/callback?code=ciw_c_test&state=${start.queryParameters['state']}',
      );
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.badRedirect.message), findsOneWidget);
    });

    testWidgets('cancelling the browser shows nothing alarming', (
      tester,
    ) async {
      await signedOut(tester);
      backend.browser.fail = const SignInException(SignInProblem.cancelled);
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.cancelled.message), findsNothing);
      expect(find.text('Sign in with Channel i'), findsOneWidget);
    });

    testWidgets('a suspended wallet is told so, with no code to exchange', (
      tester,
    ) async {
      final c = await signedOut(tester);
      backend.browser.respond = (start) => Uri.parse(
        'ciwallet://auth/callback?error=wallet_suspended&state=${start.queryParameters['state']}',
      );
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.suspended.message), findsOneWidget);
      expect(backend.api.tokensIssued, 0);
      expect(location(c), Routes.signIn);
    });

    testWidgets('a suspended error with someone else’s state is not trusted', (
      tester,
    ) async {
      await signedOut(tester);
      backend.browser.respond = (start) => Uri.parse(
        'ciwallet://auth/callback?error=wallet_suspended&state=forged',
      );
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.badRedirect.message), findsOneWidget);
    });

    testWidgets('suspended between the browser and the exchange', (
      tester,
    ) async {
      await signedOut(tester);
      backend.api.exchangeFailure = const ApiException(
        403,
        'wallet_suspended',
        '',
      );
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.suspended.message), findsOneWidget);
    });

    testWidgets('an expired code asks to try again', (tester) async {
      await signedOut(tester);
      backend.browser.respond = (start) => Uri.parse(
        'ciwallet://auth/callback?code=old&state=${start.queryParameters['state']}',
      );
      await tap(tester, 'Sign in with Channel i');
      expect(find.text(SignInProblem.expired.message), findsOneWidget);
    });
  });

  group('set-up', () {
    Future<ProviderContainer> atSetUp(WidgetTester tester) async {
      final c = await signedOut(tester);
      await tap(tester, 'Sign in with Channel i');
      return c;
    }

    testWidgets('wallet on another phone: warns before any key, then moves', (
      tester,
    ) async {
      backend.api.otherDevice = ActiveDevice(
        id: 3,
        platform: 'android',
        registeredAt: DateTime(2026, 12, 12),
      );
      final c = await atSetUp(tester);
      await tap(tester, 'Continue');

      expect(find.text('Your wallet is on another phone'), findsOneWidget);
      expect(
        find.textContaining('Android phone, set up 12 Dec 2026'),
        findsOneWidget,
      );
      expect(
        android.count('createKey'),
        0,
        reason: 'asked before the fingerprint',
      );

      await tap(tester, 'Move wallet to this phone');
      expect(backend.api.enrolments.single['replace'], isTrue);
      expect(location(c), Routes.wallet);
    });

    testWidgets('a stale sign-in for a move: sign in again, then it moves', (
      tester,
    ) async {
      backend.api
        ..otherDevice = const ActiveDevice(id: 3, platform: 'android')
        ..enrolFailures.add(
          const ApiException(403, 'fresh_sign_in_required', '', {
            'max_age_minutes': 10,
          }),
        );
      final c = await atSetUp(tester);
      await tap(tester, 'Continue');
      await tap(tester, 'Move wallet to this phone');
      expect(find.text('Please sign in again'), findsOneWidget);

      await tap(tester, 'Sign in again');
      expect(backend.browser.opened, 2);
      expect(backend.api.enrolments.single['replace'], isTrue);
      expect(location(c), Routes.wallet);
    });

    testWidgets('moved too recently: shows when it is allowed', (tester) async {
      backend.api
        ..otherDevice = const ActiveDevice(id: 3, platform: 'android')
        ..enrolFailures.add(
          const ApiException(409, 'device_change_too_soon', '', {
            'retry_after': '2027-01-03T09:30:00',
          }),
        );
      await atSetUp(tester);
      await tap(tester, 'Continue');
      await tap(tester, 'Move wallet to this phone');
      expect(find.text('Your wallet moved recently'), findsOneWidget);
      expect(find.textContaining('3 Jan at 09:30'), findsOneWidget);
    });

    testWidgets('no screen lock: explains and offers to try again', (
      tester,
    ) async {
      android.deviceSecure = false;
      await atSetUp(tester);
      await tap(tester, 'Continue');
      expect(find.text(HolderKeyError.noScreenLock.message), findsOneWidget);
      expect(find.text('Try again'), findsOneWidget);
      expect(backend.api.enrolments, isEmpty);
    });

    testWidgets('a cancelled fingerprint can be retried', (tester) async {
      final c = await atSetUp(tester);
      android.failWith = 'cancelled';
      await tap(tester, 'Continue');
      expect(find.text('Try again'), findsOneWidget);
      android.failWith = null;
      await tap(tester, 'Try again');
      expect(location(c), Routes.wallet);
    });

    testWidgets('offline: nothing breaks, try again later', (tester) async {
      backend.api.enrolFailures.add(const NetworkException('offline'));
      await atSetUp(tester);
      await tap(tester, 'Continue');
      expect(find.text('No connection'), findsOneWidget);
    });

    testWidgets('Close signs out and returns to sign-in', (tester) async {
      final c = await atSetUp(tester);
      await tap(tester, 'Close');
      expect(location(c), Routes.signIn);
      expect(backend.api.loggedOut, ['ciw_s_1']);
      expect(backend.store.session, isNull);
    });
  });

  group('signing in again on the same phone', () {
    Future<void> enrolOnce(WidgetTester tester) async {
      final c = await signedOut(tester);
      await tap(tester, 'Sign in with Channel i');
      await tap(tester, 'Continue');
      await c.read(authControllerProvider.notifier).signOut();
      await tester.pumpAndSettle();
    }

    testWidgets('re-links the enrolled key with one fingerprint, no new key', (
      tester,
    ) async {
      await enrolOnce(tester);
      await tap(tester, 'Sign in with Channel i');
      await tap(tester, 'Continue');

      expect(
        android.count('createKey'),
        1,
        reason: 'only the first set-up made a key',
      );
      final relink = backend.api.enrolments.last;
      expect(relink['relink'], isTrue);
      expect(relink['chain'], isNull, reason: 'no attestation for a re-link');
      expect(find.text('Hello, Aarav'), findsOneWidget);
    });

    testWidgets(
      'a key that never finished enrolling is replaced, not re-linked',
      (tester) async {
        android.hasKey = true; // left over, with no device ID recorded
        await signedOut(tester);
        await tap(tester, 'Sign in with Channel i');
        await tap(tester, 'Continue');
        expect(android.count('deleteKey'), 1);
        expect(android.count('createKey'), 1);
        expect(backend.api.enrolments.single['chain'], hasLength(3));
      },
    );

    testWidgets('a revoked key is deleted and a new one enrolled', (
      tester,
    ) async {
      await enrolOnce(tester);
      backend.api.enrolFailures.add(
        const ApiException(409, 'key_already_registered', ''),
      );
      await tap(tester, 'Sign in with Channel i');
      await tap(tester, 'Continue');
      expect(android.count('createKey'), 2);
      expect(backend.api.enrolments.last['relink'], isFalse);
      expect(backend.api.enrolments.last['chain'], hasLength(3));
    });
  });

  group('signed in', () {
    testWidgets('a stored session opens straight on the wallet', (
      tester,
    ) async {
      final c = await pumpApp(tester, backend: backend);
      expect(location(c), Routes.wallet);
      expect(backend.browser.opened, 0);
    });

    testWidgets(
      'renewals needing a sign-in: calm banner, cards kept, sign in re-links',
      (tester) async {
        backend.api.signInRequired = true;
        final c = await pumpApp(tester, backend: backend);
        expect(
          find.text('Sign in again to keep your credentials up to date'),
          findsOneWidget,
        );
        expect(find.text('Student ID'), findsOneWidget);

        backend.api.signInRequired = false;
        await tap(tester, 'Sign in');
        expect(location(c), Routes.setUp);
      },
    );

    testWidgets(
      'wallet moved to another phone: key deleted, dialog with the time',
      (tester) async {
        android.hasKey = true;
        backend.api.meFailure = SessionEndedException(
          'device_replaced',
          endedAt: DateTime(2027, 1, 2, 14, 5),
        );
        final c = await pumpApp(tester, backend: backend);
        expect(find.text('Your wallet moved to another phone'), findsOneWidget);
        expect(find.textContaining('On 2 Jan at 14:05'), findsOneWidget);
        expect(android.count('deleteKey'), 1);
        expect(backend.store.session, isNull);
        expect(backend.store.deviceId, isNull);

        await tap(tester, 'OK');
        expect(location(c), Routes.signIn);
        expect(find.text('Your wallet moved to another phone'), findsNothing);
      },
    );

    testWidgets('an expired session asks to sign in and keeps the key', (
      tester,
    ) async {
      backend.api.meFailure = const SessionEndedException('expired');
      final c = await pumpApp(tester, backend: backend);
      expect(location(c), Routes.signIn);
      expect(
        find.text('For your safety, sign-ins last 30 days.'),
        findsOneWidget,
      );
      expect(android.count('deleteKey'), 0);
      expect(backend.store.deviceId, 7);
    });

    testWidgets('a suspended wallet: cards removed, key kept, admin named', (
      tester,
    ) async {
      backend.api.meFailure = const SessionEndedException('suspended');
      final c = await pumpApp(tester, backend: backend);
      expect(location(c), Routes.signIn);
      expect(find.text('Your wallet is suspended'), findsOneWidget);
      expect(backend.credentials.data, isNull);
      expect(android.count('deleteKey'), 0);
      expect(backend.store.deviceId, 7);
    });

    testWidgets('Sign out ends the session and keeps the key', (tester) async {
      final c = await pumpApp(tester, backend: backend);
      await tap(tester, 'Profile');
      expect(find.text('Aarav Sharma'), findsOneWidget);
      expect(find.text('24123001'), findsOneWidget);
      expect(find.text('ciw-demo-aarav'), findsNothing);
      await tap(tester, 'Sign out');
      expect(location(c), Routes.signIn);
      expect(backend.api.loggedOut, ['ciw_s_0']);
      expect(backend.store.session, isNull);
      expect(backend.store.deviceId, 7);
    });

    testWidgets('offline at launch keeps the wallet open', (tester) async {
      backend.api.meFailure = const NetworkException('offline');
      final c = await pumpApp(tester, backend: backend);
      expect(location(c), Routes.wallet);
      expect(find.text('Hello'), findsOneWidget);
    });
  });

  group('router rules', () {
    const linked = SignedIn(Session(token: 't', subject: 's', linked: true));
    const unlinked = SignedIn(Session(token: 't', subject: 's'));

    test('each state has one place to be', () {
      expect(
        authRedirect(const AuthRestoring(), Routes.wallet, preview: false),
        Routes.start,
      );
      expect(
        authRedirect(const SignedOut(), Routes.wallet, preview: false),
        Routes.signIn,
      );
      expect(
        authRedirect(const SignedOut(), Routes.setUp, preview: false),
        Routes.signIn,
      );
      expect(
        authRedirect(const SignedOut(), Routes.moved, preview: false),
        isNull,
      );
      expect(
        authRedirect(unlinked, Routes.wallet, preview: false),
        Routes.setUp,
      );
      expect(
        authRedirect(unlinked, Routes.share, preview: false),
        Routes.setUp,
      );
      expect(
        authRedirect(linked, Routes.signIn, preview: false),
        Routes.wallet,
      );
      expect(authRedirect(linked, Routes.setUp, preview: false), Routes.wallet);
      expect(authRedirect(linked, Routes.share, preview: false), isNull);
      expect(
        authRedirect(const SignedOut(), Routes.share, preview: true),
        isNull,
      );
    });
  });

  test('PKCE matches the RFC 7636 example', () {
    final pkce = Pkce.fromVerifier(
      'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
    );
    expect(pkce.challenge, 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    final generated = Pkce.generate();
    expect(generated.verifier, hasLength(43));
    expect(generated.verifier, isNot(Pkce.generate().verifier));
  });
}
