import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../auth/auth_controller.dart';
import '../dev/preview_mode.dart';
import '../dev/sample_data.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';
import '../widgets/dates.dart';

/// Screen 11: what was shared, kept only on this phone (W5 records it).
class HistoryScreen extends StatelessWidget {
  const HistoryScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final days = <String>[];
    for (final s in sampleHistory) {
      if (!days.contains(s.day)) days.add(s.day);
    }
    return Scaffold(
      appBar: AppBar(title: const Text('History')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const Text(
            'Every share you made, newest first. This list stays on this '
            'phone and is never sent anywhere.',
            style: TextStyle(color: AppColors.textMuted),
          ),
          for (final day in days) ...[
            const SizedBox(height: 4),
            SectionLabel(day),
            FieldGroup(
              children: [
                for (final s in sampleHistory.where((s) => s.day == day))
                  ListTile(
                    leading: CircleAvatar(
                      backgroundColor: AppColors.tint,
                      foregroundColor: AppColors.primary,
                      child: Icon(
                        s.card == 'Residence'
                            ? Icons.home_outlined
                            : Icons.badge_outlined,
                        size: 20,
                      ),
                    ),
                    title: Text(s.preset),
                    subtitle: Text('${s.card} · ${s.fields}'),
                    trailing: Text(
                      s.time,
                      style: const TextStyle(color: AppColors.textMuted),
                    ),
                  ),
              ],
            ),
          ],
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          TextButton(
            // W5: asks first, then clears.
            onPressed: () {},
            child: const Text('Clear history'),
          ),
        ],
      ),
    );
  }
}

/// Screen 9. W6 fills in the real device and key details.
class ProfileScreen extends ConsumerStatefulWidget {
  const ProfileScreen({super.key});

  @override
  ConsumerState<ProfileScreen> createState() => _ProfileScreenState();
}

class _ProfileScreenState extends ConsumerState<ProfileScreen> {
  bool _signingOut = false;

  Future<void> _signOut() async {
    if (ref.read(previewModeProvider).value) {
      context.go(Routes.signIn);
      return;
    }
    setState(() => _signingOut = true);
    // W6 also deletes credentials and history from this phone.
    await ref.read(authControllerProvider.notifier).signOut();
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authControllerProvider);
    final preview = ref.watch(previewModeProvider).value;
    final me = auth is SignedIn ? auth.me : null;
    final name = preview ? 'Aarav Sharma' : (me?.name ?? '—');
    final account = preview ? '24123001' : (me?.account ?? '—');
    return Scaffold(
      appBar: AppBar(title: const Text('Profile')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const SectionLabel('Account'),
          FieldGroup(
            children: [
              FieldRow('Name', name),
              FieldRow('Channel i account', account),
            ],
          ),
          const SizedBox(height: 8),
          const SectionLabel('This phone'),
          // W6 fills these from the device and the last sync.
          const FieldGroup(
            children: [
              FieldRow('Device', 'moto g45 5G'),
              FieldRow('Key protection', 'Hardware-backed'),
              FieldRow('Last updated', 'Today, 09:42'),
            ],
          ),
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          OutlinedButton(
            onPressed: _signingOut ? null : _signOut,
            child: Text(_signingOut ? 'Signing out…' : 'Sign out'),
          ),
          const Text(
            'Signing out removes your credentials and sharing history from '
            'this phone.\nLost your phone? Sign in on your new phone. Your '
            'wallet moves there and the old phone stops working.',
            style: TextStyle(fontSize: 13, color: AppColors.textMuted),
          ),
        ],
      ),
    );
  }
}

/// Screen 10: shown on the old phone after the wallet moved (backend
/// `401 session_ended`, reason `device_replaced`). The key is already
/// deleted by then; W4 also deletes the credentials.
class MovedScreen extends ConsumerWidget {
  const MovedScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);
    final endedAt = auth is SignedOut ? auth.ended?.endedAt : null;
    final when = endedAt == null
        ? (ref.watch(previewModeProvider).value
              ? 'On 2 Jan at 14:05'
              : 'Recently')
        : 'On ${formatDateTime(endedAt)}';
    void close() {
      ref.read(authControllerProvider.notifier).acknowledgeEnded();
      context.go(Routes.signIn);
    }

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: Center(
        child: AlertDialog(
          title: const Text('Your wallet moved to another phone'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                '$when your wallet was set up on another phone, so it no '
                'longer works here.',
              ),
              const SizedBox(height: 12),
              const Text(
                'If this wasn’t you, change your Channel i password now and '
                'contact the admin.',
                style: TextStyle(fontWeight: FontWeight.w700),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: close, child: const Text('OK')),
            TextButton(
              onPressed: () {
                close();
                // Errors show on the sign-in screen's next attempt.
                ref
                    .read(authControllerProvider.notifier)
                    .signIn()
                    .catchError((Object _) {});
              },
              child: const Text('Sign in again'),
            ),
          ],
        ),
      ),
    );
  }
}
