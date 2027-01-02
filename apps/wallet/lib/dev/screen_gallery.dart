import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../routing/routes.dart';
import '../widgets/common.dart';

/// Stage builds only: every wireframe screen in one list, so the whole flow
/// can be checked on a phone before the real features exist.
class ScreenGallery extends StatelessWidget {
  const ScreenGallery({super.key});

  static const _screens = [
    ('1', 'Sign in', Routes.signIn),
    ('2', 'Set up', Routes.setUp),
    ('3', 'Wallet home', Routes.wallet),
    ('4', 'Credential details', '/wallet/credential/student'),
    ('5', 'Who is asking?', Routes.share),
    ('5b', 'Choose what to share', Routes.shareCustom),
    ('6', 'Confirm it’s you', Routes.shareConfirm),
    ('7', 'Show to the gate', Routes.shareQr),
    ('8', 'Home: can’t renew', Routes.walletCantRenew),
    ('9', 'Profile', Routes.profile),
    ('10', 'Moved to another phone', Routes.moved),
    ('11', 'History', Routes.history),
  ];

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('All screens')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const Text('Placeholders for W1. Tap a screen to open it.'),
          const SizedBox(height: 12),
          FieldGroup(
            children: [
              ListTile(
                leading: const Icon(Icons.key),
                title: const Text('Key check'),
                subtitle: const Text('Device key, fingerprint and signature'),
                trailing: const Icon(Icons.chevron_right),
                onTap: () => context.push(Routes.devKeyCheck),
              ),
            ],
          ),
          const SizedBox(height: 16),
          FieldGroup(
            children: [
              for (final (n, name, route) in _screens)
                ListTile(
                  leading: SizedBox(width: 28, child: Text(n)),
                  title: Text(name),
                  trailing: const Icon(Icons.chevron_right),
                  onTap: () => context.push(route),
                ),
            ],
          ),
        ],
      ),
    );
  }
}
