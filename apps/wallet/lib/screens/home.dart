import 'package:credential_core/credential_core.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../auth/auth_controller.dart';
import '../auth/sign_in.dart';
import '../credentials/credential_store.dart';
import '../credentials/wallet_card.dart';
import '../credentials/wallet_controller.dart';
import '../dev/preview_mode.dart';
import '../dev/sample_data.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';
import '../widgets/dates.dart';

/// How long syncing must keep failing before screen 8's banner appears.
const renewalTroubleAfter = Duration(days: 1);

/// Screen 3, with the cards on this phone (screen 8's banner when a card
/// expires soon and syncing keeps failing).
class HomeScreen extends ConsumerStatefulWidget {
  const HomeScreen({super.key, this.cantRenew = false});

  /// Screen 8 preview in the stage gallery.
  final bool cantRenew;

  @override
  ConsumerState<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends ConsumerState<HomeScreen> {
  bool _signingIn = false;

  /// Signs in again; the router then re-links this phone (one fingerprint).
  Future<void> _signInAgain() async {
    setState(() => _signingIn = true);
    try {
      await ref.read(authControllerProvider.notifier).signIn();
    } on SignInException catch (e) {
      if (mounted && e.problem != SignInProblem.cancelled) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.problem.message)));
      }
    } finally {
      if (mounted) setState(() => _signingIn = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final preview = ref.watch(previewModeProvider).value;
    final auth = ref.watch(authControllerProvider);
    final wallet = ref.watch(walletControllerProvider);
    final now = ref.watch(clockProvider).now();

    final me = auth is SignedIn ? auth.me : null;
    final firstName = preview
        ? sampleHolderName
        : me?.name?.trim().split(RegExp(r'\s+')).first;
    final signInRequired = !preview && auth is SignedIn && auth.signInRequired;

    final List<WalletCard> cards;
    final String updated;
    var cantRenew = widget.cantRenew;
    var firstSyncFailed = false;
    var noCredentials = false;
    if (preview) {
      cards = [for (final s in sampleCredentials) WalletCard.fromSample(s)];
      updated = cantRenew ? 'Last updated 3 days ago' : 'Updated today, 09:42';
    } else {
      cards = [for (final c in wallet.cards) WalletCard.fromStored(c, now)];
      final lastSync = wallet.lastSync;
      final failingSince = wallet.data?.failingSince;
      updated = lastSync != null
          ? 'Updated ${formatUpdated(lastSync, now: now)}'
          : wallet.syncing || !wallet.loaded
          ? 'Getting your credentials…'
          : 'Not updated yet';
      cantRenew =
          failingSince != null &&
          now.difference(failingSince) >= renewalTroubleAfter &&
          cards.any((c) => c.status == CredentialDisplayStatus.expiringSoon);
      firstSyncFailed =
          lastSync == null && failingSince != null && !wallet.syncing;
      noCredentials = lastSync != null && cards.isEmpty;
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Wallet')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Semantics(
            header: true,
            child: Text(
              firstName == null || firstName.isEmpty
                  ? 'Hello'
                  : 'Hello, $firstName',
              style: Theme.of(context).textTheme.headlineSmall
                  ?.copyWith(fontWeight: FontWeight.w500),
            ),
          ),
          const SizedBox(height: 4),
          Text(
            updated,
            style: const TextStyle(fontSize: 13, color: AppColors.textMuted),
          ),
          if (signInRequired) ...[
            const SizedBox(height: 12),
            const InfoBanner(
              title: 'Sign in again to keep your credentials up to date',
              body:
                  'Your credentials still work until they expire. Signing in '
                  'lets them renew.',
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                onPressed: _signingIn ? null : _signInAgain,
                child: Text(_signingIn ? 'Signing in…' : 'Sign in'),
              ),
            ),
          ],
          if (cantRenew) ...[
            const SizedBox(height: 12),
            const InfoBanner(
              title: 'Some credentials expire soon',
              body: 'Please connect to the internet so they can be renewed.',
            ),
          ],
          if (firstSyncFailed) ...[
            const SizedBox(height: 12),
            const InfoBanner(
              title: 'Can’t get your credentials yet',
              body:
                  'Connect to the internet. They download as soon as the app '
                  'can reach the Channel i Wallet server.',
            ),
          ],
          if (noCredentials) ...[
            const SizedBox(height: 24),
            const _NoCredentials(),
          ],
          const SizedBox(height: 12),
          for (final c in cards) ...[
            CredentialCard(
              card: c,
              onTap: () => context.push(Routes.credential(c.id)),
            ),
            const SizedBox(height: 12),
          ],
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: cards.any((c) => c.shareable)
                ? () => context.push(Routes.share)
                : null,
            child: const Text('Share a credential'),
          ),
        ],
      ),
    );
  }
}

class _NoCredentials extends StatelessWidget {
  const _NoCredentials();

  @override
  Widget build(BuildContext context) => Column(
    children: [
      const Icon(Icons.badge_outlined, size: 40, color: AppColors.textMuted),
      const SizedBox(height: 8),
      Text(
        'No credentials',
        style: Theme.of(context).textTheme.titleMedium,
        textAlign: TextAlign.center,
      ),
      const SizedBox(height: 4),
      const Text(
        'Channel i shows no role that comes with a wallet credential, such as '
        'Student, Faculty or Staff.',
        textAlign: TextAlign.center,
        style: TextStyle(color: AppColors.textMuted),
      ),
    ],
  );
}

class CredentialCard extends StatelessWidget {
  const CredentialCard({super.key, required this.card, this.onTap});
  final WalletCard card;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    // Expired and revoked cards stay visible but read as inactive.
    final inactive = card.inactive;
    return Card(
      clipBehavior: Clip.antiAlias,
      color: inactive ? AppColors.background : null,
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
                  card.kind.toUpperCase(),
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w500,
                    letterSpacing: 0.6,
                    color: inactive ? AppColors.textMuted : AppColors.primary,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  card.title,
                  style: TextStyle(
                    fontSize: 20,
                    fontWeight: FontWeight.w500,
                    color: inactive ? AppColors.textMuted : null,
                  ),
                ),
                if (card.summary.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    card.summary,
                    style: const TextStyle(color: AppColors.textMuted),
                  ),
                ],
                const SizedBox(height: 8),
                StatusChip(card.status),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Screen 4: view only; sharing always starts from home.
class CredentialDetailsScreen extends ConsumerWidget {
  const CredentialDetailsScreen({super.key, required this.credentialId});
  final String credentialId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final WalletCard? card;
    if (ref.watch(previewModeProvider).value) {
      final sample = sampleCredentialById(credentialId);
      card = sample == null ? null : WalletCard.fromSample(sample);
    } else {
      final now = ref.watch(clockProvider).now();
      final stored = ref
          .watch(walletControllerProvider)
          .cards
          .where((c) => c.slot == credentialId)
          .firstOrNull;
      card = stored == null ? null : WalletCard.fromStored(stored, now);
    }
    if (card == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Credential')),
        body: const Center(child: Text('This credential is no longer here.')),
      );
    }
    return Scaffold(
      appBar: AppBar(title: Text(card.title)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Align(
            alignment: Alignment.centerLeft,
            child: StatusChip(card.status),
          ),
          if (card.inactive) ...[
            const SizedBox(height: 12),
            InfoBanner(
              title: card.status == CredentialDisplayStatus.revoked
                  ? 'This credential was revoked'
                  : 'This credential expired',
              body:
                  'It can’t be shared any more. A new one arrives here if you '
                  'are still eligible.',
            ),
          ],
          const SizedBox(height: 8),
          const SectionLabel('Details'),
          FieldGroup(
            children: [
              for (final (label, value) in card.fields) FieldRow(label, value),
            ],
          ),
        ],
      ),
    );
  }
}
