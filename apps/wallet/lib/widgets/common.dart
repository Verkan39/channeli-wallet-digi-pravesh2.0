import 'package:material_ui/material_ui.dart';

import 'package:credential_core/credential_core.dart';

import '../theme/app_colors.dart';

/// The app icon (logo on its lavender tile). Decorative next to the app name,
/// so screen readers skip it.
class AppIcon extends StatelessWidget {
  const AppIcon({super.key, this.size = 96});
  final double size;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: Image.asset(
      'assets/logo/app_icon.png',
      width: size,
      height: size,
      filterQuality: FilterQuality.medium,
    ),
  );
}

/// Small uppercase heading above a group, e.g. "THIS PHONE".
class SectionLabel extends StatelessWidget {
  const SectionLabel(this.text, {super.key});
  final String text;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(top: 8, bottom: 8),
    child: Semantics(
      header: true,
      child: Text(
        text.toUpperCase(),
        style: const TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w500,
          letterSpacing: 0.7,
          color: AppColors.textMuted,
        ),
      ),
    ),
  );
}

/// White rounded block of rows separated by thin lines.
class FieldGroup extends StatelessWidget {
  const FieldGroup({super.key, required this.children});
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => Card(
    clipBehavior: Clip.antiAlias,
    // Each row is its own accessibility node with its own bounds; as a
    // container the card would stretch the last tappable row over the group.
    semanticContainer: false,
    child: Column(
      children: [
        for (var i = 0; i < children.length; i++) ...[
          if (i > 0) const Divider(),
          children[i],
        ],
      ],
    ),
  );
}

/// Label above value, read as one item by TalkBack.
class FieldRow extends StatelessWidget {
  const FieldRow(this.label, this.value, {super.key});
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) => MergeSemantics(
    child: Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      child: SizedBox(
        width: double.infinity,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              label,
              style: const TextStyle(fontSize: 13, color: AppColors.textMuted),
            ),
            const SizedBox(height: 2),
            Text(value, style: const TextStyle(fontSize: 16)),
          ],
        ),
      ),
    ),
  );
}

/// Credential status as icon + word (never colour alone).
class StatusChip extends StatelessWidget {
  const StatusChip(this.status, {super.key});
  final CredentialDisplayStatus status;

  @override
  Widget build(BuildContext context) {
    final (label, icon, fg, bg) = switch (status) {
      CredentialDisplayStatus.valid => (
        'Valid',
        Icons.check,
        AppColors.valid,
        AppColors.validBg,
      ),
      CredentialDisplayStatus.expiringSoon => (
        'Expiring soon',
        Icons.info_outline,
        AppColors.expiring,
        AppColors.expiringBg,
      ),
      CredentialDisplayStatus.expired => (
        'Expired',
        Icons.close,
        AppColors.danger,
        AppColors.dangerBg,
      ),
      CredentialDisplayStatus.revoked => (
        'Revoked',
        Icons.close,
        AppColors.danger,
        AppColors.dangerBg,
      ),
    };
    return Semantics(
      label: 'Status: $label',
      excludeSemantics: true,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(12),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 14, color: fg),
            const SizedBox(width: 4),
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w500,
                color: fg,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Calm lavender notice with a bold title and one line of text.
class InfoBanner extends StatelessWidget {
  const InfoBanner({super.key, required this.title, required this.body});
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) => MergeSemantics(
    child: Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: AppColors.tint,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: AppColors.primary.withValues(alpha: 0.35)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: const TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w700,
              color: AppColors.primary,
            ),
          ),
          const SizedBox(height: 4),
          Text(body, style: const TextStyle(fontSize: 14)),
        ],
      ),
    ),
  );
}

/// Amber notice for something the user should decide on (screen 2).
class WarningBanner extends StatelessWidget {
  const WarningBanner({super.key, required this.title, required this.body});
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) => MergeSemantics(
    child: Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: AppColors.expiringBg,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: AppColors.expiring.withValues(alpha: 0.5)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: const TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w700,
              color: AppColors.expiring,
            ),
          ),
          const SizedBox(height: 4),
          Text(body, style: const TextStyle(fontSize: 14)),
        ],
      ),
    ),
  );
}

/// Primary and secondary actions pinned to the bottom of a screen.
class BottomActions extends StatelessWidget {
  const BottomActions({super.key, required this.children});
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => SafeArea(
    top: false,
    child: Padding(
      padding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 8,
        children: children,
      ),
    ),
  );
}
