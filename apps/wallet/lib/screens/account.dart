import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../dev/sample_data.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';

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
class ProfileScreen extends StatelessWidget {
  const ProfileScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Profile')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: const [
          SectionLabel('Account'),
          FieldGroup(
            children: [
              FieldRow('Name', 'Aarav Sharma'),
              FieldRow('Channel i account', '24123001'),
            ],
          ),
          SizedBox(height: 8),
          SectionLabel('This phone'),
          FieldGroup(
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
            // W6: ends the session and deletes credentials and history.
            onPressed: () => context.go(Routes.signIn),
            child: const Text('Sign out'),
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
/// `401 session_ended`, reason `device_replaced`). W4 deletes local data
/// before showing it.
class MovedScreen extends StatelessWidget {
  const MovedScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.transparent,
      body: Center(
        child: AlertDialog(
          title: const Text('Your wallet moved to another phone'),
          content: const Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'On 2 Jan at 14:05 your wallet was set up on another phone, '
                'so it no longer works here.',
              ),
              SizedBox(height: 12),
              Text(
                'If this wasn’t you, change your Channel i password now and '
                'contact the admin.',
                style: TextStyle(fontWeight: FontWeight.w700),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => context.go(Routes.signIn),
              child: const Text('OK'),
            ),
            TextButton(
              onPressed: () => context.go(Routes.signIn),
              child: const Text('Sign in again'),
            ),
          ],
        ),
      ),
    );
  }
}
