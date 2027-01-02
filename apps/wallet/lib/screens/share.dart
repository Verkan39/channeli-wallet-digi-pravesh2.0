import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../dev/sample_data.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';

/// Screen 5: "Who is asking?". W5 builds the real request from the choice.
class ShareScreen extends StatefulWidget {
  const ShareScreen({super.key});

  @override
  State<ShareScreen> createState() => _ShareScreenState();
}

class _ShareScreenState extends State<ShareScreen> {
  // Without a Residence card, presets that need one are hidden.
  final bool _hasResidence = sampleCredentials.any((c) => c.id == 'residence');
  late final List<SamplePreset> _presets = [
    for (final p in samplePresets)
      if (!p.needsResidence || _hasResidence) p,
  ];
  late SamplePreset _selected = _presets.first;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Share')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Semantics(
            header: true,
            child: Text(
              'Who is asking?',
              style: Theme.of(context).textTheme.titleLarge
                  ?.copyWith(fontWeight: FontWeight.w700),
            ),
          ),
          const SizedBox(height: 12),
          RadioGroup<SamplePreset>(
            groupValue: _selected,
            onChanged: (p) => setState(() => _selected = p ?? _selected),
            child: FieldGroup(
              children: [
                for (final p in _presets)
                  RadioListTile<SamplePreset>(
                    value: p,
                    title: Text(p.name),
                    subtitle: Text(p.fields),
                    selected: p == _selected,
                    tileColor: AppColors.surface,
                    selectedTileColor: AppColors.tint,
                  ),
                ListTile(
                  leading: const Icon(Icons.tune),
                  title: const Text('Custom'),
                  subtitle: const Text('Choose the fields yourself'),
                  trailing: const Icon(Icons.chevron_right),
                  onTap: () => context.push(Routes.shareCustom),
                ),
              ],
            ),
          ),
          SectionLabel('${_selected.name} will see'),
          FieldGroup(
            children: [
              for (final f in _selected.fields.split(', '))
                FieldRow(_capitalise(f), 'From your card'),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Nothing else is shared.',
            style: TextStyle(fontSize: 13, color: AppColors.textMuted),
          ),
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: () => context.push(Routes.shareConfirm),
            child: const Text('Share with fingerprint'),
          ),
          TextButton(
            onPressed: () => context.pop(),
            child: const Text('Cancel'),
          ),
        ],
      ),
    );
  }

  static String _capitalise(String s) =>
      s.isEmpty ? s : s[0].toUpperCase() + s.substring(1);
}

/// Screen 5b: pick one card, then switch each field on or off.
class CustomShareScreen extends StatefulWidget {
  const CustomShareScreen({super.key});

  @override
  State<CustomShareScreen> createState() => _CustomShareScreenState();
}

class _CustomShareScreenState extends State<CustomShareScreen> {
  SampleCredential _card = sampleCredentials.first;
  final Map<String, Set<String>> _on = {
    for (final c in sampleCredentials)
      c.id: {for (final (label, _) in c.fields) label},
  };

  @override
  Widget build(BuildContext context) {
    final selected = _on[_card.id]!;
    return Scaffold(
      appBar: AppBar(title: const Text('Choose what to share')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const SectionLabel('Which card?'),
          SegmentedButton<String>(
            segments: [
              for (final c in sampleCredentials)
                ButtonSegment(value: c.id, label: Text(c.kind)),
            ],
            selected: {_card.id},
            onSelectionChanged: (s) =>
                setState(() => _card = sampleCredentialById(s.first)!),
          ),
          const SizedBox(height: 12),
          FieldGroup(
            children: [
              for (final (label, value) in _card.fields)
                SwitchListTile(
                  title: Text(label),
                  subtitle: Text(value),
                  value: selected.contains(label),
                  onChanged: (on) => setState(
                    () => on ? selected.add(label) : selected.remove(label),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Always included: issued by IIT Roorkee · valid until 31 Jan 2027',
            style: TextStyle(fontSize: 13, color: AppColors.textMuted),
          ),
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: selected.isEmpty
                ? null
                : () => context.push(Routes.shareConfirm),
            child: Text(
              selected.length == 1
                  ? 'Share 1 field with fingerprint'
                  : 'Share ${selected.length} fields with fingerprint',
            ),
          ),
        ],
      ),
    );
  }
}

/// Screen 6 stand-in: looks like Android's BiometricPrompt sheet over the
/// share screen. In W5 the real prompt appears, shown by the Keystore when the
/// device key signs the presentation; this widget then goes away.
class ConfirmSheet extends StatelessWidget {
  const ConfirmSheet({super.key, this.verifier = 'Hostel gate'});
  final String verifier;

  @override
  Widget build(BuildContext context) {
    final muted = Theme.of(context).textTheme.bodyMedium
        ?.copyWith(color: AppColors.textMuted);
    return Align(
      alignment: Alignment.bottomCenter,
      // Full width, like Android's own prompt sheet.
      child: Material(
        type: MaterialType.canvas,
        color: AppColors.surface,
        borderRadius: const BorderRadius.vertical(top: Radius.circular(28)),
        child: SafeArea(
          top: false,
          child: Container(
            width: double.infinity,
            padding: const EdgeInsets.fromLTRB(24, 28, 24, 12),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Semantics(
                  header: true,
                  child: Text(
                    'Confirm it’s you',
                    style: Theme.of(context).textTheme.titleLarge
                        ?.copyWith(fontWeight: FontWeight.w500),
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  'Use your fingerprint to share with $verifier',
                  textAlign: TextAlign.center,
                  style: muted,
                ),
                const SizedBox(height: 24),
                // W1 placeholder: tapping the sensor icon stands in for a
                // successful fingerprint.
                Semantics(
                  button: true,
                  label: 'Fingerprint sensor. Tap to continue (placeholder)',
                  excludeSemantics: true,
                  child: InkResponse(
                    onTap: () => context.pushReplacement(Routes.shareQr),
                    radius: 40,
                    child: Container(
                      width: 64,
                      height: 64,
                      decoration: const BoxDecoration(
                        color: AppColors.tint,
                        shape: BoxShape.circle,
                      ),
                      child: const Icon(
                        Icons.fingerprint,
                        size: 36,
                        color: AppColors.primary,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                Text('Touch the sensor', style: muted),
                const SizedBox(height: 8),
                TextButton(
                  // W5: the prompt's own "Use PIN" fallback.
                  onPressed: () => context.pushReplacement(Routes.shareQr),
                  child: const Text('Use PIN instead'),
                ),
                TextButton(
                  onPressed: () => context.pop(),
                  style: TextButton.styleFrom(
                    foregroundColor: AppColors.textMuted,
                  ),
                  child: const Text('Cancel'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Screen 7: the QR is replaced every [AppConfig.qrRefresh]. W5 draws the
/// real SD-JWT+KB presentation and blocks screenshots.
class ShowQrScreen extends ConsumerStatefulWidget {
  const ShowQrScreen({super.key});

  @override
  ConsumerState<ShowQrScreen> createState() => _ShowQrScreenState();
}

class _ShowQrScreenState extends ConsumerState<ShowQrScreen> {
  Timer? _timer;
  late int _period;
  late int _secondsLeft;
  int _generation = 1;

  @override
  void initState() {
    super.initState();
    _period = ref.read(appConfigProvider).qrRefresh.inSeconds;
    _secondsLeft = _period;
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
  }

  void _tick() => setState(() {
    if (--_secondsLeft <= 0) {
      // W5: sign a fresh key-binding JWT (new iat) here.
      _secondsLeft = _period;
      _generation++;
    }
  });

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final seconds = _secondsLeft;
    return Scaffold(
      appBar: AppBar(title: const Text('Show to the gate')),
      body: ListView(
        padding: const EdgeInsets.all(24),
        children: [
          Text(
            'Hostel gate',
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.titleLarge
                ?.copyWith(fontWeight: FontWeight.w500),
          ),
          const SizedBox(height: 16),
          Semantics(
            label: 'QR code for Hostel gate, new code in $seconds seconds',
            excludeSemantics: true,
            child: AspectRatio(
              aspectRatio: 1,
              child: Container(
                decoration: BoxDecoration(
                  color: AppColors.surface,
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: AppColors.border),
                ),
                alignment: Alignment.center,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(
                      Icons.qr_code_2,
                      size: 120,
                      color: AppColors.textMuted,
                    ),
                    Text(
                      'Code $_generation (real QR in W5)',
                      style: const TextStyle(color: AppColors.textMuted),
                    ),
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(height: 16),
          ExcludeSemantics(
            child: Text(
              'New code in 0:${seconds.toString().padLeft(2, '0')}',
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w500),
            ),
          ),
          const SizedBox(height: 8),
          ExcludeSemantics(
            child: LinearProgressIndicator(
              value: seconds / _period,
              minHeight: 6,
              borderRadius: BorderRadius.circular(3),
            ),
          ),
          const SizedBox(height: 8),
          const Text(
            'Sharing: hostel name, photo',
            textAlign: TextAlign.center,
            style: TextStyle(color: AppColors.textMuted),
          ),
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: () => context.go(Routes.wallet),
            child: const Text('Done'),
          ),
        ],
      ),
    );
  }
}
