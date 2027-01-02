import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:channeli_wallet/app.dart';
import 'package:channeli_wallet/auth/session.dart';
import 'package:channeli_wallet/auth/sign_in.dart';
import 'package:channeli_wallet/config/app_config.dart';
import 'package:channeli_wallet/credentials/credential_store.dart';
import 'package:channeli_wallet/dev/preview_mode.dart';
import 'package:channeli_wallet/routing/router.dart';
import 'package:channeli_wallet/routing/routes.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'support/fake_backend.dart';

final stage = AppConfig(
  flavor: Flavor.stage,
  backendUrl: Uri.parse('http://localhost:8000'),
  // The test issuer's identifier (test-vectors), so synced test credentials
  // verify.
  issuerId: 'https://issuer.example',
  verifierAudience: 'digipravesh://verifier',
  qrRefresh: const Duration(seconds: 30),
);

final prod = AppConfig(
  flavor: Flavor.prod,
  backendUrl: Uri.parse('https://wallet.example.org'),
  issuerId: 'https://wallet.example.org',
  verifierAudience: 'digipravesh://verifier',
  qrRefresh: const Duration(seconds: 30),
);

/// The app against a fake backend. By default it starts signed in with this
/// phone linked (device 7), as after set-up; [signedIn] false starts fresh.
Future<ProviderContainer> pumpApp(
  WidgetTester tester, {
  AppConfig? config,
  bool signedIn = true,
  TestBackend? backend,
}) async {
  final b = backend ?? TestBackend();
  if (signedIn && b.store.session == null) {
    // As after set-up: this phone's key is enrolled and linked.
    b.store
      ..session = const Session(
        token: 'ciw_s_0',
        subject: 'ciw-demo-aarav',
        linked: true,
      )
      ..deviceId = 7;
    b.android.hasKey = true;
    b.api.holderJwk = b.android.key.publicJwk;
  }
  // A typical phone screen, so layouts are tested at real size.
  tester.view.physicalSize = const Size(1080, 2400);
  tester.view.devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  final container = ProviderContainer(
    overrides: [
      appConfigProvider.overrideWithValue(config ?? stage),
      sessionStoreProvider.overrideWithValue(b.store),
      issuerApiProvider.overrideWithValue(b.api),
      browserAuthProvider.overrideWithValue(b.browser),
      credentialStoreProvider.overrideWithValue(b.credentials),
      clockProvider.overrideWithValue(b.clock),
    ],
  );
  addTearDown(container.dispose);
  await tester.pumpWidget(
    UncontrolledProviderScope(container: container, child: const WalletApp()),
  );
  await settle(tester);
  return container;
}

Future<void> tap(WidgetTester tester, String text) async {
  await tester.tap(find.text(text));
  await settle(tester);
}

/// Like pumpAndSettle, but also lets real asynchronous work finish:
/// signature checks in `jose` (credential verification during sync) do not
/// complete on the test's fake clock alone.
Future<void> settle(WidgetTester tester) async {
  for (var i = 0; i < 3; i++) {
    await tester.pumpAndSettle();
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 20)),
    );
  }
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('opens on sign-in with the logo and stage ribbon', (
    tester,
  ) async {
    await pumpApp(tester, signedIn: false);
    expect(find.text('Channel i Wallet'), findsOneWidget);
    expect(find.text('Sign in with Channel i'), findsOneWidget);
    expect(find.byType(Image), findsOneWidget);
    expect(find.byType(Banner), findsOneWidget);
  });

  testWidgets('bottom navigation switches between the three tabs', (
    tester,
  ) async {
    final c = await pumpApp(tester);
    c.read(routerProvider).go(Routes.wallet);
    await tester.pumpAndSettle();

    await tap(tester, 'History');
    expect(find.text('Nothing shared yet'), findsOneWidget);
    expect(find.text('Clear history'), findsNothing);
    await tap(tester, 'Profile');
    expect(find.text('Sign out'), findsOneWidget);
    expect(find.text('Update now'), findsNothing);
    expect(find.text('Remove this phone'), findsNothing);
    await tap(tester, 'Wallet');
    expect(find.text('Hello, Aarav'), findsOneWidget);
  });

  testWidgets('card opens view-only details with no sharing or dates', (
    tester,
  ) async {
    final c = await pumpApp(tester);
    c.read(routerProvider).go(Routes.wallet);
    await tester.pumpAndSettle();

    await tap(tester, 'Student ID');
    expect(find.text('Enrolment number'), findsOneWidget);
    expect(find.textContaining('Share'), findsNothing);
    expect(find.textContaining('Valid until'), findsNothing);
  });

  testWidgets('share: presets, custom field toggles, confirm, QR countdown', (
    tester,
  ) async {
    final c = await pumpApp(tester);
    c.read(routerProvider).go(Routes.wallet);
    await tester.pumpAndSettle();

    await tap(tester, 'Share a credential');
    expect(find.text('Who is asking?'), findsOneWidget);
    expect(find.text('Hostel gate: I live here'), findsOneWidget);

    await tap(tester, 'Custom');
    expect(find.text('Share 7 fields with fingerprint'), findsOneWidget);
    await tester.tap(find.widgetWithText(SwitchListTile, 'Degree'));
    await tester.pumpAndSettle();
    expect(find.text('Share 6 fields with fingerprint'), findsOneWidget);

    await tap(tester, 'Share 6 fields with fingerprint');
    // Screen 6: the fingerprint sheet over the share screen.
    expect(find.text('Confirm it’s you'), findsOneWidget);
    expect(find.text('Touch the sensor'), findsOneWidget);
    expect(find.text('Use PIN instead'), findsOneWidget);
    expect(find.text('Choose what to share'), findsOneWidget); // still behind
    await tester.tap(find.byIcon(Icons.fingerprint));
    await tester.pumpAndSettle();
    expect(find.text('New code in 0:30'), findsOneWidget);
    await tester.pump(const Duration(seconds: 6));
    expect(find.text('New code in 0:24'), findsOneWidget);
    await tester.pump(const Duration(seconds: 25));
    expect(find.text('Code 2 (real QR in W5)'), findsOneWidget);

    await tap(tester, 'Done');
    expect(find.text('Hello, Aarav'), findsOneWidget);
  });

  testWidgets('cancelling the fingerprint sheet returns to sharing', (
    tester,
  ) async {
    final c = await pumpApp(tester);
    c.read(routerProvider).go(Routes.share);
    await tester.pumpAndSettle();
    await tap(tester, 'Share with fingerprint');
    // The sheet's Cancel is the topmost one (the share screen's is behind).
    await tester.tap(find.text('Cancel').last);
    await tester.pumpAndSettle();
    expect(find.text('Confirm it’s you'), findsNothing);
    expect(find.text('Who is asking?'), findsOneWidget);
  });

  testWidgets('screen 8 preview shows the calm renewal banner', (tester) async {
    final c = await pumpApp(tester);
    c.read(previewModeProvider).value = true;
    c.read(routerProvider).go(Routes.walletCantRenew);
    await tester.pumpAndSettle();
    expect(find.text('Some credentials expire soon'), findsOneWidget);
    expect(find.text('Last updated 3 days ago'), findsOneWidget);
  });

  testWidgets('screen gallery opens every screen in stage', (tester) async {
    await pumpApp(tester, signedIn: false);
    await tap(tester, 'All screens (stage builds only)');
    await tap(tester, 'Who is asking?');
    expect(find.text('Share with fingerprint'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tap(tester, 'Set up');
    expect(find.text('Your wallet is on another phone'), findsOneWidget);
  });

  testWidgets('production: no stage ribbon, no screen gallery', (tester) async {
    final c = await pumpApp(tester, config: prod, signedIn: false);
    expect(find.byType(Banner), findsNothing);
    expect(find.text('All screens (stage builds only)'), findsNothing);
    c.read(routerProvider).go(Routes.devScreens);
    await tester.pumpAndSettle();
    expect(find.text('Sign in with Channel i'), findsOneWidget);
  });

  testWidgets('every screen meets Android tap-target and contrast guidelines', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final c = await pumpApp(tester);
    c.read(previewModeProvider).value = true;
    for (final route in [
      Routes.signIn,
      Routes.setUp,
      Routes.wallet,
      Routes.credential('student'),
      Routes.share,
      Routes.shareCustom,
      Routes.shareConfirm,
      Routes.history,
      Routes.profile,
      Routes.moved,
    ]) {
      c.read(routerProvider).go(route);
      await tester.pumpAndSettle();
      await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
      await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
      await expectLater(tester, meetsGuideline(textContrastGuideline));
    }
    handle.dispose();
  });
}
