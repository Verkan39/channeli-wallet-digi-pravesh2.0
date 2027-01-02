import 'dart:async';

import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:channeli_wallet/credentials/wallet_controller.dart';
import 'package:channeli_wallet/routing/routes.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'navigation_test.dart' show pumpApp, settle, tap;
import 'sign_in_test.dart' show location;
import 'support/fake_backend.dart';

void main() {
  late TestBackend backend;

  setUp(() => backend = TestBackend());

  Future<ProviderContainer> open(WidgetTester tester) =>
      pumpApp(tester, backend: backend);

  /// Starts a sync and lets it finish. Not awaited directly: credential
  /// checks need real async time, which [settle] provides.
  Future<void> syncAgain(WidgetTester tester, ProviderContainer c) async {
    unawaited(c.read(walletControllerProvider.notifier).sync());
    await settle(tester);
  }

  testWidgets('home shows the real cards after the first sync', (tester) async {
    await open(tester);
    expect(find.text('Hello, Aarav'), findsOneWidget);
    expect(find.text('Updated today, 09:42'), findsOneWidget);
    expect(find.text('Student ID'), findsOneWidget);
    expect(
      find.text('B.Tech · Computer Science and Engineering'),
      findsOneWidget,
    );
    expect(find.text('Rajendra Bhawan'), findsOneWidget);
    expect(find.text('Valid'), findsNWidgets(2));
    expect(backend.credentials.data!.cards, hasLength(2));
  });

  testWidgets('details show the verified fields, view-only', (tester) async {
    await open(tester);
    await tap(tester, 'Student ID');
    expect(find.text('23114001'), findsOneWidget);
    expect(find.text('Year'), findsOneWidget);
    expect(find.text('Your ID photo'), findsOneWidget);
    expect(find.textContaining('Share'), findsNothing);
  });

  testWidgets('a Faculty card opens although its ID has a colon', (
    tester,
  ) async {
    backend.api.eligible
      ..clear()
      ..['facultyStaff:FacultyMember'] = (
        'facultyStaff',
        {
          'role': 'FacultyMember',
          'department': 'Electrical Engineering',
          'designation': 'Associate Professor',
        },
      );
    await open(tester);
    expect(find.text('Faculty ID'), findsOneWidget);
    await tap(tester, 'Faculty ID');
    expect(find.text('Faculty member'), findsOneWidget);
    expect(find.text('Associate Professor'), findsOneWidget);
  });

  testWidgets(
    'a lost role leaves a greyed Revoked card that cannot be shared',
    (tester) async {
      final c = await open(tester);
      backend.api.eligible.remove('residence');
      await syncAgain(tester, c);

      expect(find.text('Revoked'), findsOneWidget);
      expect(find.text('Rajendra Bhawan'), findsOneWidget);
      await tap(tester, 'Residence');
      expect(find.text('This credential was revoked'), findsOneWidget);
    },
  );

  testWidgets('with only inactive cards, sharing is off', (tester) async {
    final c = await open(tester);
    backend.api.eligible.clear();
    await syncAgain(tester, c);
    final share = tester.widget<FilledButton>(
      find.widgetWithText(FilledButton, 'Share a credential'),
    );
    expect(share.onPressed, isNull);
  });

  testWidgets('no eligible role: "No credentials" with the reason', (
    tester,
  ) async {
    backend.api.eligible.clear();
    await open(tester);
    expect(find.text('No credentials'), findsOneWidget);
    expect(
      find.textContaining('no role that comes with a wallet'),
      findsOneWidget,
    );
  });

  testWidgets('offline on the very first open: a calm banner, nothing else', (
    tester,
  ) async {
    backend.api.syncFailure = const NetworkException('offline');
    final c = await open(tester);
    expect(find.text('Can’t get your credentials yet'), findsOneWidget);
    expect(find.text('Not updated yet'), findsOneWidget);
    expect(find.text('No credentials'), findsNothing);

    backend.api.syncFailure = null;
    await syncAgain(tester, c);
    expect(find.text('Student ID'), findsOneWidget);
    expect(backend.credentials.data!.failingSince, isNull);
  });

  testWidgets('screen 8: a card expiring soon and syncing failing over a day', (
    tester,
  ) async {
    final c = await open(tester);
    backend.api.syncFailure = const NetworkException('offline');
    backend.clock.advance(const Duration(days: 24));
    await syncAgain(tester, c);
    expect(find.text('Expiring soon'), findsNWidgets(2));
    expect(find.text('Some credentials expire soon'), findsNothing);

    backend.clock.advance(const Duration(days: 1, hours: 1));
    await syncAgain(tester, c);
    expect(find.text('Some credentials expire soon'), findsOneWidget);
    expect(find.text('Updated 10 Jan, 09:42'), findsOneWidget);
  });

  testWidgets('cards still show offline, and expire on their date', (
    tester,
  ) async {
    final c = await open(tester);
    backend.api.syncFailure = const NetworkException('offline');
    backend.clock.advance(const Duration(days: 31));
    await syncAgain(tester, c);
    expect(find.text('Expired'), findsNWidgets(2));
    expect(find.text('Student ID'), findsOneWidget);
  });

  testWidgets('Profile shows when the cards were last updated', (tester) async {
    await open(tester);
    await tap(tester, 'Profile');
    expect(find.text('Today, 09:42'), findsOneWidget);
  });

  group('credentials leave the phone', () {
    testWidgets('on sign-out', (tester) async {
      final c = await open(tester);
      await tap(tester, 'Profile');
      await tap(tester, 'Sign out');
      expect(location(c), Routes.signIn);
      expect(backend.credentials.data, isNull);
    });

    testWidgets('when the wallet moved to another phone', (tester) async {
      final c = await open(tester);
      backend.api.meFailure = SessionEndedException(
        'device_replaced',
        endedAt: DateTime(2027, 1, 10, 9, 40),
      );
      await syncAgain(tester, c);
      expect(find.text('Your wallet moved to another phone'), findsOneWidget);
      expect(backend.credentials.data, isNull);
    });

    testWidgets('but stay when only the session expired', (tester) async {
      final c = await open(tester);
      backend.api.meFailure = const SessionEndedException('expired');
      await syncAgain(tester, c);
      expect(location(c), Routes.signIn);
      expect(backend.credentials.data!.cards, hasLength(2));
    });
  });

  testWidgets('someone else signing in never sees the previous cards', (
    tester,
  ) async {
    final c = await open(tester);
    final aaravCards = backend.credentials.data!.cards
        .map((c) => c.jti)
        .toSet();
    backend.api.meFailure = const SessionEndedException('expired');
    await syncAgain(tester, c);

    backend.api
      ..meFailure = null
      ..subject = 'ciw-demo-diya'
      ..name = 'Diya Verma';
    await tap(tester, 'Sign in with Channel i');
    await tap(tester, 'Continue');

    expect(find.text('Hello, Diya'), findsOneWidget);
    expect(backend.api.heldSeen.last, isEmpty);
    final now = backend.credentials.data!;
    expect(now.subject, 'ciw-demo-diya');
    expect(
      now.cards.map((c) => c.jti).toSet().intersection(aaravCards),
      isEmpty,
    );
  });
}
