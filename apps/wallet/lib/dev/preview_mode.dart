import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

/// Stage builds only: the screen gallery turns this on so every screen can be
/// opened without signing in. A real sign-in turns it off.
final previewModeProvider = Provider<ValueNotifier<bool>>((ref) {
  final notifier = ValueNotifier(false);
  ref.onDispose(notifier.dispose);
  return notifier;
});
