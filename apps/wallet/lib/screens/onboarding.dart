import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';

/// Screen 1. W3 replaces the button's action with Channel i sign-in.
class SignInScreen extends ConsumerWidget {
  const SignInScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(appConfigProvider);
    return Scaffold(
      body: SafeArea(
        child: Column(
          children: [
            Expanded(
              child: Center(
                child: SingleChildScrollView(
                  padding: const EdgeInsets.symmetric(horizontal: 24),
                  child: Column(
                    children: [
                      const AppIcon(),
                      const SizedBox(height: 24),
                      Text(
                        'Channel i Wallet',
                        style: Theme.of(context).textTheme.headlineSmall
                            ?.copyWith(fontWeight: FontWeight.w700),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 8),
                      const Text(
                        'Your IIT Roorkee credentials, kept safely on this '
                        'phone.',
                        textAlign: TextAlign.center,
                        style: TextStyle(color: AppColors.textMuted),
                      ),
                    ],
                  ),
                ),
              ),
            ),
            BottomActions(
              children: [
                FilledButton(
                  onPressed: () => context.go(Routes.setUp),
                  child: const Text('Sign in with Channel i'),
                ),
                const Text(
                  'Opens Channel i in your browser. We never see your '
                  'password.',
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 13, color: AppColors.textMuted),
                ),
                if (config.isStage)
                  TextButton(
                    onPressed: () => context.push(Routes.devScreens),
                    child: const Text('All screens (stage builds only)'),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Screen 2. W2–W3 fill in the real steps (key, fingerprint, download).
class SetUpScreen extends StatelessWidget {
  const SetUpScreen({super.key, this.walletOnOtherPhone = true});

  /// Shows the "wallet is on another phone" warning (backend
  /// `device_already_enrolled`). Always on in W1 to show the design.
  final bool walletOnOtherPhone;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Set up')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Semantics(
            header: true,
            child: Text(
              'One-time setup',
              style: Theme.of(context).textTheme.titleLarge
                  ?.copyWith(fontWeight: FontWeight.w500),
            ),
          ),
          const SizedBox(height: 8),
          const Text(
            'Your wallet creates a key that never leaves this phone. Your '
            'credentials only work with it.',
            style: TextStyle(color: AppColors.textMuted),
          ),
          const SizedBox(height: 16),
          const FieldGroup(
            children: [
              _Step(1, 'Create a secure key', 'Done', done: true),
              _Step(
                2,
                'Confirm with fingerprint or PIN',
                'Needed every time you share',
              ),
              _Step(
                3,
                'Download your credentials',
                'Student, Residence, Staff',
              ),
            ],
          ),
          if (walletOnOtherPhone) ...[
            const SizedBox(height: 16),
            const WarningBanner(
              title: 'Your wallet is on another phone',
              body:
                  'Android phone, set up 12 Dec 2026. Continuing moves your '
                  'wallet here, and it stops working on that phone.',
            ),
          ],
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: () => context.go(Routes.wallet),
            child: const Text('Next'),
          ),
          TextButton(
            onPressed: () => context.go(Routes.signIn),
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }
}

class _Step extends StatelessWidget {
  const _Step(this.number, this.title, this.detail, {this.done = false});
  final int number;
  final String title;
  final String detail;
  final bool done;

  @override
  Widget build(BuildContext context) => MergeSemantics(
    child: ListTile(
      leading: CircleAvatar(
        radius: 14,
        backgroundColor: done ? AppColors.valid : AppColors.tint,
        foregroundColor: done ? Colors.white : AppColors.primary,
        child: done
            ? const Icon(Icons.check, size: 16, semanticLabel: 'Done')
            : Text('$number', style: const TextStyle(fontSize: 13)),
      ),
      title: Text(title, style: const TextStyle(fontWeight: FontWeight.w500)),
      subtitle: Text(detail),
    ),
  );
}
