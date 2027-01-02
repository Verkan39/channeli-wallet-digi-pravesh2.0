import 'package:channeli_wallet/routing/router.dart';
import 'package:channeli_wallet/routing/routes.dart';
import 'package:flutter_test/flutter_test.dart';

import 'navigation_test.dart' show pumpApp, prod;
import 'support/fake_android.dart';
import 'support/fake_backend.dart';

void main() {
  testWidgets('key check creates a key, signs and verifies', (tester) async {
    final c = await pumpApp(tester, signedIn: false, backend: TestBackend());
    c.read(routerProvider).push(Routes.devKeyCheck);
    await tester.pumpAndSettle();
    expect(find.text('Screen lock set'), findsOneWidget);

    await tester.tap(find.text('Create key'));
    await tester.pumpAndSettle();
    expect(find.text('Hardware-backed (TEE)'), findsOneWidget);
    expect(find.text('43 / 43 characters'), findsOneWidget);
    expect(find.text('3 certificates'), findsOneWidget);

    await tester.tap(find.text('Sign with fingerprint'));
    // Signature verification in `jose` does real async work.
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(seconds: 1)),
    );
    await tester.pumpAndSettle();
    expect(find.text('Signed and verified (64 bytes)'), findsOneWidget);
  });

  testWidgets('a cancelled prompt shows the reason', (tester) async {
    final android = FakeAndroid()..hasKey = true;
    final c = await pumpApp(
      tester,
      signedIn: false,
      backend: TestBackend(android: android),
    );
    c.read(routerProvider).push(Routes.devKeyCheck);
    await tester.pumpAndSettle();
    android.failWith = 'cancelled';
    await tester.tap(find.text('Sign with fingerprint'));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Cancelled. Nothing was shared.'),
      findsOneWidget,
    );
  });

  testWidgets('production builds cannot open key check', (tester) async {
    final c = await pumpApp(
      tester,
      config: prod,
      signedIn: false,
      backend: TestBackend(),
    );
    c.read(routerProvider).go(Routes.devKeyCheck);
    await tester.pumpAndSettle();
    expect(find.text('Key check'), findsNothing);
  });
}
