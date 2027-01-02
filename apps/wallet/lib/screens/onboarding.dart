import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/issuer_api.dart';
import '../auth/auth_controller.dart';
import '../auth/device_setup.dart';
import '../auth/sign_in.dart';
import '../config/app_config.dart';
import '../dev/preview_mode.dart';
import '../keys/holder_key.dart';
import '../routing/routes.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';
import '../widgets/dates.dart';

/// Screen 1: sign in with Channel i in the system browser.
class SignInScreen extends ConsumerStatefulWidget {
  const SignInScreen({super.key});

  @override
  ConsumerState<SignInScreen> createState() => _SignInScreenState();
}

class _SignInScreenState extends ConsumerState<SignInScreen> {
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    // The wallet moved to another phone: explain it over this screen.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final auth = ref.read(authControllerProvider);
      if (mounted &&
          auth is SignedOut &&
          auth.ended?.reason == 'device_replaced') {
        context.push(Routes.moved);
      }
    });
  }

  Future<void> _signIn() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    ref.read(authControllerProvider.notifier).acknowledgeEnded();
    try {
      await ref.read(authControllerProvider.notifier).signIn();
    } on SignInException catch (e) {
      debugPrint('sign-in: $e');
      if (mounted && e.problem != SignInProblem.cancelled) {
        setState(() => _error = e.problem.message);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final config = ref.watch(appConfigProvider);
    final auth = ref.watch(authControllerProvider);
    final ended = auth is SignedOut ? auth.ended : null;
    final notice = ended == null ? null : _endedNotice(ended);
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
                      if (notice != null) ...[
                        const SizedBox(height: 24),
                        InfoBanner(title: notice.$1, body: notice.$2),
                      ],
                    ],
                  ),
                ),
              ),
            ),
            BottomActions(
              children: [
                if (_error != null)
                  Semantics(
                    liveRegion: true,
                    child: Text(
                      _error!,
                      textAlign: TextAlign.center,
                      style: const TextStyle(color: AppColors.danger),
                    ),
                  ),
                FilledButton(
                  onPressed: _busy ? null : _signIn,
                  child: Text(_busy ? 'Signing in…' : 'Sign in with Channel i'),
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

  /// Why the last session ended (backend/API.md, "Ended sessions"). The
  /// wallet moving away has its own dialog; signing out needs no message.
  static (String, String)? _endedNotice(SessionEndedException e) =>
      switch (e.reason) {
        'device_revoked' => (
          'This phone was removed',
          'An admin removed this phone from your wallet. Sign in to set it up again.',
        ),
        'not_eligible' => (
          'No credentials right now',
          'Channel i shows no role that comes with a wallet credential, so you '
              'were signed out.',
        ),
        'suspended' => (
          'Your wallet is suspended',
          'An admin suspended your wallet, and your credentials were removed '
              'from this phone. Contact the Channel i Wallet admin.',
        ),
        'expired' => (
          'Please sign in again',
          'For your safety, sign-ins last 30 days.',
        ),
        'admin' || 'revoked' || 'invalid' => (
          'Please sign in again',
          'You were signed out of the wallet.',
        ),
        _ => null,
      };
}

/// Screen 2: creates this phone's key, confirms it with the fingerprint and
/// links it to the account. A phone that was set up before only confirms.
class SetUpScreen extends ConsumerStatefulWidget {
  const SetUpScreen({super.key});

  @override
  ConsumerState<SetUpScreen> createState() => _SetUpScreenState();
}

class _SetUpScreenState extends ConsumerState<SetUpScreen> {
  SetUpStep? _step;
  bool _busy = false;
  SetUpException? _problem;

  /// The user agreed to move the wallet from their other phone.
  bool _moveAgreed = false;

  Future<void> _run() async {
    final auth = ref.read(authControllerProvider);
    if (auth is! SignedIn) return;
    setState(() {
      _busy = true;
      _problem = null;
    });
    final controller = ref.read(authControllerProvider.notifier);
    try {
      await ref
          .read(deviceSetupProvider)
          .run(
            auth.session,
            replaceExisting: _moveAgreed,
            onStep: (step) {
              if (mounted) setState(() => _step = step);
            },
          );
      await controller.markLinked();
    } on SetUpException catch (e) {
      debugPrint('set-up: $e');
      if (mounted) setState(() => _problem = e);
    } on SessionEndedException catch (e) {
      await controller.sessionEnded(e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Moving the wallet needs a recent sign-in; the user already agreed, so
  /// the move continues straight after signing in again.
  Future<void> _signInAgainAndMove() async {
    setState(() => _busy = true);
    try {
      await ref.read(authControllerProvider.notifier).signIn();
    } on SignInException catch (e) {
      debugPrint('sign-in: $e');
      if (mounted) setState(() => _busy = false);
      return;
    }
    await _run();
  }

  Future<void> _close() async {
    setState(() => _busy = true);
    await ref.read(authControllerProvider.notifier).signOut();
  }

  @override
  Widget build(BuildContext context) {
    if (ref.watch(previewModeProvider).value) return const _SetUpPreview();
    final problem = _problem;
    final stepIndex = _step?.index ?? -1;
    bool done(SetUpStep s) => stepIndex > s.index;

    final (String label, VoidCallback action) = switch (problem?.problem) {
      SetUpProblem.otherPhone => (
        'Move wallet to this phone',
        () {
          _moveAgreed = true;
          _run();
        },
      ),
      SetUpProblem.freshSignInRequired => (
        'Sign in again',
        _signInAgainAndMove,
      ),
      SetUpProblem.tooSoon ||
      SetUpProblem.attestationRefused => ('Close', _close),
      SetUpProblem.key
          when problem!.keyError == HolderKeyError.notHardwareBacked =>
        ('Close', _close),
      null => ('Continue', _run),
      _ => ('Try again', _run),
    };

    return Scaffold(
      appBar: AppBar(
        title: const Text('Set up'),
        automaticallyImplyLeading: false,
      ),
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
          FieldGroup(
            children: [
              _Step(
                1,
                'Create a secure key',
                'Kept in this phone’s security hardware',
                done: done(SetUpStep.creatingKey),
                active:
                    _busy &&
                    (_step == SetUpStep.creatingKey ||
                        _step == SetUpStep.checking),
              ),
              _Step(
                2,
                'Confirm with fingerprint or PIN',
                'Needed every time you share',
                done: done(SetUpStep.confirming),
                active: _busy && _step == SetUpStep.confirming,
              ),
              _Step(
                3,
                'Link this phone to your account',
                'Then your credentials arrive',
                done: _step == SetUpStep.done,
                active: _busy && _step == SetUpStep.registering,
              ),
            ],
          ),
          if (problem != null) ...[
            const SizedBox(height: 16),
            _ProblemBanner(problem),
          ],
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: _busy ? null : action,
            child: Text(_busy ? 'Setting up…' : label),
          ),
          TextButton(
            onPressed: _busy ? null : _close,
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }
}

class _ProblemBanner extends StatelessWidget {
  const _ProblemBanner(this.problem);
  final SetUpException problem;

  @override
  Widget build(BuildContext context) {
    switch (problem.problem) {
      case SetUpProblem.otherPhone:
        final other = problem.otherDevice;
        final since = other?.registeredAt == null
            ? ''
            : ', set up ${formatDate(other!.registeredAt!)}';
        final platform = other?.platform == 'ios' ? 'iPhone' : 'Android phone';
        return WarningBanner(
          title: 'Your wallet is on another phone',
          body:
              '$platform$since. Continuing moves your wallet here, and it '
              'stops working on that phone.',
        );
      case SetUpProblem.freshSignInRequired:
        return const InfoBanner(
          title: 'Please sign in again',
          body:
              'For your safety, moving your wallet needs a sign-in from the '
              'last 10 minutes.',
        );
      case SetUpProblem.tooSoon:
        final after = problem.retryAfter;
        return WarningBanner(
          title: 'Your wallet moved recently',
          body: after == null
              ? 'A wallet can move to a new phone once a day. Try again later.'
              : 'A wallet can move to a new phone once a day. You can move it '
                    'here after ${formatDateTime(after)}.',
        );
      case SetUpProblem.attestationRefused:
        return const WarningBanner(
          title: 'This phone can’t hold the wallet',
          body:
              'The server could not confirm that this phone keeps the wallet '
              'key in secure hardware.',
        );
      case SetUpProblem.key:
        return InfoBanner(
          title: 'Setup didn’t finish',
          body: problem.keyError?.message ?? 'Something went wrong. Try again.',
        );
      case SetUpProblem.offline:
        return const InfoBanner(
          title: 'No connection',
          body: 'Can’t reach the Channel i Wallet server. Check your internet connection.',
        );
      case SetUpProblem.server:
        return const InfoBanner(
          title: 'Setup didn’t finish',
          body: 'The Channel i Wallet server had a problem. Try again in a few minutes.',
        );
    }
  }
}

/// The set-up screen as designed, with sample data, for the stage gallery.
class _SetUpPreview extends StatelessWidget {
  const _SetUpPreview();

  @override
  Widget build(BuildContext context) => Scaffold(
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
              'Link this phone to your account',
              'Then your credentials arrive',
            ),
          ],
        ),
        const SizedBox(height: 16),
        const WarningBanner(
          title: 'Your wallet is on another phone',
          body:
              'Android phone, set up 12 Dec 2026. Continuing moves your '
              'wallet here, and it stops working on that phone.',
        ),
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

class _Step extends StatelessWidget {
  const _Step(
    this.number,
    this.title,
    this.detail, {
    this.done = false,
    this.active = false,
  });
  final int number;
  final String title;
  final String detail;
  final bool done;
  final bool active;

  @override
  Widget build(BuildContext context) => MergeSemantics(
    child: ListTile(
      leading: CircleAvatar(
        radius: 14,
        backgroundColor: done ? AppColors.valid : AppColors.tint,
        foregroundColor: done ? Colors.white : AppColors.primary,
        child: done
            ? const Icon(Icons.check, size: 16, semanticLabel: 'Done')
            : active
            ? const SizedBox.square(
                dimension: 14,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  semanticsLabel: 'In progress',
                ),
              )
            : Text('$number', style: const TextStyle(fontSize: 13)),
      ),
      title: Text(title, style: const TextStyle(fontWeight: FontWeight.w500)),
      subtitle: Text(detail),
    ),
  );
}
