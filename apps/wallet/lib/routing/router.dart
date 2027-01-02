import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../dev/key_check_screen.dart';
import '../dev/screen_gallery.dart';
import '../screens/account.dart';
import '../screens/home.dart';
import '../screens/onboarding.dart';
import '../screens/share.dart';
import 'routes.dart';

final routerProvider = Provider<GoRouter>((ref) {
  final config = ref.watch(appConfigProvider);
  final router = GoRouter(
    initialLocation: Routes.signIn,
    // W3 adds: no session → sign-in; signed in but no key → set-up.
    redirect: (context, state) {
      if (state.matchedLocation.startsWith('/dev/') && !config.isStage) {
        return Routes.signIn;
      }
      return null;
    },
    routes: [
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
class TabShell extends StatelessWidget {
  const TabShell({super.key, required this.shell});
  final StatefulNavigationShell shell;

  @override
  Widget build(BuildContext context) {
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
