import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../auth/auth_controller.dart';
import '../config/app_config.dart';
import '../credentials/wallet_controller.dart';
import '../dev/key_check_screen.dart';
import '../dev/preview_mode.dart';
import '../dev/screen_gallery.dart';
import '../screens/account.dart';
import '../screens/home.dart';
import '../screens/onboarding.dart';
import '../screens/share.dart';
import 'routes.dart';

// The "wallet moved" dialog is shown over sign-in after the session ended.
const _signedOutRoutes = {Routes.signIn, Routes.moved};
const _setUpRoutes = {Routes.setUp};

/// Where the app may be, given the sign-in state:
///
/// - no session → sign-in;
/// - signed in, this phone not linked yet → set-up;
/// - signed in and linked → the wallet (sign-in and set-up are skipped).
String? authRedirect(AuthState auth, String location, {required bool preview}) {
  if (preview) return location == Routes.start ? Routes.signIn : null;
  return switch (auth) {
    AuthRestoring() => location == Routes.start ? null : Routes.start,
    SignedOut() => _signedOutRoutes.contains(location) ? null : Routes.signIn,
    SignedIn(linked: false) =>
      _setUpRoutes.contains(location) ? null : Routes.setUp,
    SignedIn() =>
      location == Routes.start ||
              _signedOutRoutes.contains(location) ||
              _setUpRoutes.contains(location)
          ? Routes.wallet
          : null,
  };
}

final routerProvider = Provider<GoRouter>((ref) {
  final config = ref.watch(appConfigProvider);
  final preview = ref.watch(previewModeProvider);
  final refresh = ValueNotifier(0);
  ref
    ..listen(authControllerProvider, (_, _) => refresh.value++)
    ..onDispose(refresh.dispose);
  if (!config.isStage) preview.value = false;
  final router = GoRouter(
    initialLocation: Routes.start,
    refreshListenable: Listenable.merge([refresh, preview]),
    redirect: (context, state) {
      final location = state.matchedLocation;
      if (location.startsWith('/dev/')) {
        // The gallery and key check are for stage builds only, signed in or not.
        return config.isStage ? null : Routes.signIn;
      }
      return authRedirect(
        ref.read(authControllerProvider),
        location,
        preview: config.isStage && preview.value,
      );
    },
    routes: [
      GoRoute(
        path: Routes.start,
        builder: (context, state) => const Scaffold(),
      ),
      GoRoute(
        path: Routes.signIn,
        builder: (context, state) => const SignInScreen(),
      ),
      GoRoute(
        path: Routes.setUp,
        builder: (context, state) => const SetUpScreen(),
      ),
      GoRoute(
        path: Routes.moved,
        // Drawn over whatever screen was showing, dimmed, like a dialog.
        pageBuilder: (context, state) => CustomTransitionPage(
          opaque: false,
          barrierColor: Colors.black54,
          child: const MovedScreen(),
          transitionsBuilder: (context, animation, _, child) =>
              FadeTransition(opacity: animation, child: child),
        ),
      ),
      StatefulShellRoute.indexedStack(
        builder: (context, state, shell) => TabShell(shell: shell),
        branches: [
          StatefulShellBranch(
            routes: [
              GoRoute(
                path: Routes.wallet,
                builder: (context, state) => HomeScreen(
                  cantRenew: state.uri.queryParameters['state'] == 'cant-renew',
                ),
                routes: [
                  GoRoute(
                    path: 'credential/:id',
                    builder: (context, state) => CredentialDetailsScreen(
                      credentialId: state.pathParameters['id']!,
                    ),
                  ),
                ],
              ),
            ],
          ),
          StatefulShellBranch(
            routes: [
              GoRoute(
                path: Routes.history,
                builder: (context, state) => const HistoryScreen(),
              ),
            ],
          ),
          StatefulShellBranch(
            routes: [
              GoRoute(
                path: Routes.profile,
                builder: (context, state) => const ProfileScreen(),
              ),
            ],
          ),
        ],
      ),
      GoRoute(
        path: Routes.share,
        builder: (context, state) => const ShareScreen(),
        routes: [
          GoRoute(
            path: 'custom',
            builder: (context, state) => const CustomShareScreen(),
          ),
          GoRoute(
            path: 'confirm',
            // Slides up over the dimmed share screen, like Android's
            // fingerprint prompt.
            pageBuilder: (context, state) => CustomTransitionPage(
              opaque: false,
              barrierColor: Colors.black54,
              barrierDismissible: true,
              child: const ConfirmSheet(),
              transitionsBuilder: (context, animation, _, child) =>
                  SlideTransition(
                    position: Tween(begin: const Offset(0, 1), end: Offset.zero)
                        .chain(CurveTween(curve: Curves.easeOutCubic))
                        .animate(animation),
                    child: child,
                  ),
            ),
          ),
          GoRoute(
            path: 'qr',
            builder: (context, state) => const ShowQrScreen(),
          ),
        ],
      ),
      GoRoute(
        path: Routes.devScreens,
        builder: (context, state) => const ScreenGallery(),
      ),
      GoRoute(
        path: Routes.devKeyCheck,
        builder: (context, state) => const KeyCheckScreen(),
      ),
    ],
  );
  ref.onDispose(router.dispose);
  return router;
});

/// Wallet / History / Profile bottom navigation around the tab screens.
///
/// Coming back to the app syncs the cards and checks whether renewals need a
/// new sign-in, whichever tab is open.
class TabShell extends ConsumerStatefulWidget {
  const TabShell({super.key, required this.shell});
  final StatefulNavigationShell shell;

  @override
  ConsumerState<TabShell> createState() => _TabShellState();
}

class _TabShellState extends ConsumerState<TabShell> {
  late final AppLifecycleListener _lifecycle;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(
      onResume: () {
        ref.read(authControllerProvider.notifier).refreshMe();
        ref.read(walletControllerProvider.notifier).sync();
      },
    );
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final shell = widget.shell;
    return Scaffold(
      body: shell,
      bottomNavigationBar: DecoratedBox(
        decoration: BoxDecoration(
          border: Border(
            top: BorderSide(color: Theme.of(context).colorScheme.outline),
          ),
        ),
        child: NavigationBar(
          selectedIndex: shell.currentIndex,
          onDestinationSelected: (i) =>
              shell.goBranch(i, initialLocation: i == shell.currentIndex),
          destinations: const [
            NavigationDestination(
              icon: Icon(Icons.account_balance_wallet_outlined),
              selectedIcon: Icon(Icons.account_balance_wallet),
              label: 'Wallet',
            ),
            NavigationDestination(icon: Icon(Icons.history), label: 'History'),
            NavigationDestination(
              icon: Icon(Icons.person_outline),
              selectedIcon: Icon(Icons.person),
              label: 'Profile',
            ),
          ],
        ),
      ),
    );
  }
}
