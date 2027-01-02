import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../api/issuer_api.dart';
import '../auth/auth_controller.dart';
import '../auth/session.dart';
import 'credential_store.dart';
import 'credential_sync.dart';

class WalletState {
  const WalletState({this.data, this.loaded = false, this.syncing = false});

  static const empty = WalletState();

  /// Stored cards and sync times, or null before loading / when signed out.
  final WalletData? data;

  /// The stored cards were read (so an empty list really means "none").
  final bool loaded;
  final bool syncing;

  List<StoredCredential> get cards => data?.cards ?? const [];
  DateTime? get lastSync => data?.lastSync;

  /// No sync has ever succeeded for this person on this phone.
  bool get neverSynced => data?.lastSync == null;

  WalletState copyWith({WalletData? data, bool? loaded, bool? syncing}) =>
      WalletState(
        data: data ?? this.data,
        loaded: loaded ?? this.loaded,
        syncing: syncing ?? this.syncing,
      );
}

/// The cards on this phone. Syncs when someone is signed in with this phone
/// linked (app open, right after set-up) and whenever [sync] is called (the
/// app coming back to the foreground). There is no background sync: cards are
/// renewed in their last 7 days, and opening the app in that time is enough.
class WalletController extends Notifier<WalletState> {
  CredentialStore get _store => ref.read(credentialStoreProvider);
  Future<void>? _running;
  String? _token;

  @override
  WalletState build() {
    ref.listen<AuthState>(authControllerProvider, (previous, next) {
      if (next is SignedIn && next.linked) {
        if (next.session.token != _token) unawaited(_start(next.session));
      } else {
        _token = null;
        state = WalletState.empty;
      }
    }, fireImmediately: true);
    return WalletState.empty;
  }

  Future<void> _start(Session session) async {
    _token = session.token;
    var data = await _store.read();
    if (data != null && data.subject != session.subject) {
      // Someone else signed in on this phone: never show their cards.
      await _store.clear();
      data = null;
    }
    if (_token != session.token) return;
    state = WalletState(data: data, loaded: true);
    await sync();
  }

  /// Syncs now, unless a sync is already running (then waits for it).
  Future<void> sync() =>
      _running ??= _sync().whenComplete(() => _running = null);

  Future<void> _sync() async {
    final auth = ref.read(authControllerProvider);
    // Before the stored cards are read, [_start] syncs once they are.
    if (auth is! SignedIn || !auth.linked || !state.loaded) return;
    final session = auth.session;
    state = state.copyWith(syncing: true);
    final stored = state.data;
    try {
      final result = await ref
          .read(credentialSyncProvider)
          .run(session, stored);
      if (_token != session.token) return;
      await _store.write(result.data);
      state = WalletState(data: result.data, loaded: true);
      ref
          .read(authControllerProvider.notifier)
          .setSignInRequired(result.signInRequired);
    } on SyncFailed catch (e) {
      debugPrint('sync: $e');
      if (_token != session.token) return;
      if (e.problem == SyncProblem.notLinked) {
        state = state.copyWith(syncing: false);
        await ref.read(authControllerProvider.notifier).relinkNeeded();
        return;
      }
      final now = ref.read(clockProvider).now();
      final data = (stored ?? WalletData(subject: session.subject)).copyWith(
        failingSince: stored?.failingSince ?? now,
      );
      await _store.write(data);
      state = WalletState(data: data, loaded: true);
    } on SessionEndedException catch (e) {
      state = state.copyWith(syncing: false);
      await ref.read(authControllerProvider.notifier).sessionEnded(e);
    }
  }
}

final walletControllerProvider =
    NotifierProvider<WalletController, WalletState>(WalletController.new);
