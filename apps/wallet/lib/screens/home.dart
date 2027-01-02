import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../dev/sample_data.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';

/// Screen 3 (and screen 8 when [cantRenew] is set). W4 replaces the sample
/// cards with synced credentials.
class HomeScreen extends StatelessWidget {
  const HomeScreen({super.key, this.cantRenew = false});

  /// Screen 8: a card expires soon and syncing keeps failing.
  final bool cantRenew;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Wallet')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Semantics(
            header: true,
            child: Text(
              'Hello, $sampleHolderName',
              style: Theme.of(context).textTheme.headlineSmall
                  ?.copyWith(fontWeight: FontWeight.w500),
            ),
          ),
          const SizedBox(height: 4),
          Text(
            cantRenew ? 'Last updated 3 days ago' : 'Updated today, 09:42',
            style: const TextStyle(fontSize: 13, color: AppColors.textMuted),
          ),
          if (cantRenew) ...[
            const SizedBox(height: 12),
            const InfoBanner(
              title: 'Some credentials expire soon',
              body: 'Please connect to the internet so they can be renewed.',
            ),
          ],
          const SizedBox(height: 12),
          for (final c in sampleCredentials) ...[
            CredentialCard(
              credential: c,
              onTap: () => context.push(Routes.credential(c.id)),
            ),
            const SizedBox(height: 12),
          ],
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: () => context.push(Routes.share),
            child: const Text('Share a credential'),
          ),
        ],
      ),
    );
  }
}

class CredentialCard extends StatelessWidget {
  const CredentialCard({super.key, required this.credential, this.onTap});
  final SampleCredential credential;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) => Card(
    clipBehavior: Clip.antiAlias,
    child: InkWell(
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: SizedBox(
          width: double.infinity,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                credential.kind.toUpperCase(),
                style: const TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w500,
                  letterSpacing: 0.6,
                  color: AppColors.primary,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                credential.title,
                style: const TextStyle(
                  fontSize: 20,
                  fontWeight: FontWeight.w500,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                credential.summary,
                style: const TextStyle(color: AppColors.textMuted),
              ),
              const SizedBox(height: 8),
              StatusChip(credential.status),
            ],
          ),
        ),
      ),
    ),
  );
}

/// Screen 4: view only; sharing always starts from home.
class CredentialDetailsScreen extends StatelessWidget {
  const CredentialDetailsScreen({super.key, required this.credentialId});
  final String credentialId;

  @override
  Widget build(BuildContext context) {
    final credential = sampleCredentialById(credentialId);
    if (credential == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Credential')),
        body: const Center(child: Text('This credential is no longer here.')),
      );
    }
    return Scaffold(
      appBar: AppBar(title: Text(credential.title)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Align(
            alignment: Alignment.centerLeft,
            child: StatusChip(credential.status),
          ),
          const SizedBox(height: 8),
          const SectionLabel('Details'),
          FieldGroup(
            children: [
              for (final (label, value) in credential.fields)
                FieldRow(label, value),
            ],
          ),
        ],
      ),
    );
  }
}
