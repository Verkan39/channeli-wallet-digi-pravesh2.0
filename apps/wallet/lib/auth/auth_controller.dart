import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../api/issuer_api.dart';
import '../keys/holder_key.dart';
import 'session.dart';
import '../dev/preview_mode.dart';
import 'sign_in.dart';

/// Whether the wallet is signed in, and what the server last said about the
/// person. Drives the router (see routing/router.dart).
sealed class AuthState {
  const AuthState();
}

/// Reading the stored session at launch.
class AuthRestoring extends AuthState {
  const AuthRestoring();
}

class SignedOut extends AuthState {
  const SignedOut({this.ended});

  /// Why the last session stopped working, when the server ended it; shown
  /// once on the sign-in screen.
  final SessionEndedException? ended;
}

class SignedIn extends AuthState {
  const SignedIn(this.session, {this.me});
  final Session session;

  /// The latest `/api/me`, or null until it arrives (or while offline).
  final Me? me;

  /// This phone's key is enrolled or re-linked for this session.
  bool get linked => session.linked;

  /// Channel i refused the stored refresh token: renewals need a new sign-in.
  bool get signInRequired => me?.signInRequired ?? false;
}

class AuthController extends Notifier<AuthState> {
  SessionStore get _store => ref.read(sessionStoreProvider);
  IssuerApi get _api => ref.read(issuerApiProvider);

  @override
  AuthState build() {
    unawaited(Future.microtask(_restore));
    return const AuthRestoring();
  }

  Future<void> _restore() async {
    final session = await _store.read();
    if (session == null) {
      state = const SignedOut();
      return;
    }
    state = SignedIn(session);
    if (session.linked) await refreshMe();
  }

  /// Signs in through the system browser. Throws [SignInException]; on
  /// success the router moves on to set-up.
  Future<void> signIn() async {
    final session = await ref.read(signInServiceProvider).signIn();
    state = SignedIn(session);
    ref.read(previewModeProvider).value = false;
  }

  /// Called by set-up once this phone's key is linked to the session.
  Future<void> markLinked() async {
    final current = state;
    if (current is! SignedIn) return;
    final session = current.session.copyWith(linked: true);
    await _store.write(session);
    state = SignedIn(session, me: current.me);
    await refreshMe();
  }

  /// Fetches `/api/me` (the name and `sign_in_required`). Offline or server
  /// trouble keeps what is shown; an ended session signs out.
  Future<void> refreshMe() async {
    final current = state;
    if (current is! SignedIn) return;
    try {
      final me = await _api.me(current.session.token);
      final now = state;
      if (now is SignedIn && now.session.token == current.session.token) {
        state = SignedIn(now.session, me: me);
      }
    } on SessionEndedException catch (e) {
      await sessionEnded(e);
    } on Object catch (e) {
      debugPrint('refreshMe: $e');
    }
  }

  /// Any request answered `401`: the wallet on this phone stops. When the
  /// wallet moved away or this phone was removed, the key is useless and is
  /// deleted too (W4 also deletes the credentials).
  Future<void> sessionEnded(SessionEndedException e) async {
    await _store.clear();
    if (e.deviceGone) {
      try {
        await ref.read(holderKeyStoreProvider).deleteKey(walletKeyAlias);
      } on Object catch (error) {
        debugPrint('deleteKey: $error');
      }
      await _store.clearDeviceId();
    }
    state = SignedOut(ended: e);
  }

  /// Ends the session on the server (and, in Channel i mode, its grant), then
  /// forgets it here. The device key stays, so the next sign-in re-links it.
  Future<void> signOut() async {
    final current = state;
    if (current is SignedIn) {
      try {
        await _api.logout(current.session.token);
      } on Object catch (e) {
        // Offline or already ended: the session expires on its own.
        debugPrint('logout: $e');
      }
    }
    await _store.clear();
    state = const SignedOut();
  }

  /// The sign-in screen showed why the last session ended.
  void acknowledgeEnded() {
    if (state case SignedOut(ended: _?)) state = const SignedOut();
  }
}

final authControllerProvider = NotifierProvider<AuthController, AuthState>(
  AuthController.new,
);
