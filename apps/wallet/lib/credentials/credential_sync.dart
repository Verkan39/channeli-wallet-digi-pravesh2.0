import 'package:credential_core/credential_core.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../api/issuer_api.dart';
import '../auth/session.dart';
import '../config/app_config.dart';
import '../keys/holder_key.dart';
import 'credential_store.dart';

enum SyncProblem {
  /// No answer from the server, or it could not read Channel i right now.
  offline,

  /// The server answered with something unexpected.
  server,

  /// This session is not linked to this phone's key (or the key is gone):
  /// set-up must run again.
  notLinked,
}

class SyncFailed implements Exception {
  const SyncFailed(this.problem, [this.detail]);
  final SyncProblem problem;

  /// For logs only.
  final String? detail;

  @override
  String toString() => 'SyncFailed(${problem.name}: $detail)';
}

class SyncResult {
  const SyncResult(this.data, {this.signInRequired = false, this.rejected = 0});
  final WalletData data;
  final bool signInRequired;

  /// Credentials the server sent that failed the wallet's checks and were
  /// thrown away.
  final int rejected;
}

/// A received credential may be up to this far "in the future" by the
/// phone's clock. Generous on purpose: the wallet is only storing a
/// credential from its own issuer over HTTPS, and a phone with a wrong clock
/// should still get its cards. The gate's verifier keeps its strict limit.
const receivedCredentialClockSkew = Duration(days: 1);

/// Card order on home: Student, Faculty/Staff, then Residence.
int _slotRank(String slot) => switch (slot) {
  'student' => 0,
  'residence' => 2,
  _ => 1,
};

/// One sync with the issuer (backend/API.md, `POST /api/credentials/sync`).
///
/// Every new credential is checked with `credential_core`'s
/// [IssuedCredentialVerifier] (issuer signature and `iss`, every disclosure
/// matching the signed digests, bound to this phone's key) before it is kept.
/// A sync that fails changes nothing that is stored.
class CredentialSync {
  CredentialSync({
    required this.config,
    required this.api,
    required this.keys,
    required this.clock,
  });

  final AppConfig config;
  final IssuerApi api;
  final HolderKeyStore keys;
  final Clock clock;

  /// Throws [SyncFailed], or [SessionEndedException] when the session ended.
  Future<SyncResult> run(Session session, WalletData? stored) async {
    final current = stored != null && stored.subject == session.subject
        ? stored
        : WalletData(subject: session.subject);
    final held = [
      for (final c in current.cards)
        if (c.held) c.jti,
    ];

    final SyncResponse response;
    try {
      response = await api.sync(session.token, held: held);
    } on NetworkException catch (e) {
      throw SyncFailed(SyncProblem.offline, '$e');
    } on ApiException catch (e) {
      throw switch (e.code) {
        'device_not_enrolled' => SyncFailed(SyncProblem.notLinked, e.code),
        'data_source_unavailable' => SyncFailed(SyncProblem.offline, e.code),
        _ when e.status >= 500 => SyncFailed(SyncProblem.offline, e.code),
        _ => SyncFailed(SyncProblem.server, '${e.status} ${e.code}'),
      };
    }

    var issuerKeys = current.issuerKeys;
    final received = <StoredCredential>[];
    var rejected = 0;
    if (response.credentials.isNotEmpty) {
      final Map<String, Object?> holderJwk;
      try {
        holderJwk = await keys.publicJwk(walletKeyAlias);
      } on HolderKeyException catch (e) {
        throw SyncFailed(SyncProblem.notLinked, '$e');
      }
      if (issuerKeys.isEmpty) issuerKeys = await _fetchKeys();
      var refreshed = false;
      for (final issued in response.credentials) {
        var result = await _verify(issued, issuerKeys, holderJwk);
        if (result.outcome.failure == VerificationFailure.unknownKey &&
            !refreshed) {
          // The issuer started signing with a new key since the last fetch.
          issuerKeys = await _fetchKeys();
          refreshed = true;
          result = await _verify(issued, issuerKeys, holderJwk);
        }
        final credential = result.credential;
        if (credential == null) {
          rejected++;
          debugPrint(
            'Rejected a ${issued.info.credentialType} credential: '
            '${result.outcome.failure?.name}',
          );
          continue;
        }
        received.add(
          StoredCredential(
            slot: issued.info.slot,
            type: credential.credentialType,
            jti: credential.jti,
            issuedAt: credential.issuerJwt.envelope.issuedAt,
            expiresAt: credential.expiresAt,
            claims: credential.claims,
            sdJwt: issued.sdJwt,
          ),
        );
      }
    }

    final now = clock.now();
    final bySlot = {for (final c in current.cards) c.slot: c};
    final discard = response.delete.toSet();
    final revokedNow = {
      for (final a in response.active)
        if (a.status == 'revoked') a.jti,
    };
    bySlot.updateAll((slot, card) {
      if (card.held && discard.contains(card.jti)) {
        // Discarded before its expiry and not replaced: it was revoked. A
        // replaced card is overwritten just below.
        return card.discarded(revoked: card.expiresAt.isAfter(now));
      }
      if (revokedNow.contains(card.jti)) return card.withRevoked();
      return card;
    });
    for (final card in received) {
      bySlot[card.slot] = card;
    }
    final cards = bySlot.values.toList()
      ..sort((a, b) {
        final rank = _slotRank(a.slot).compareTo(_slotRank(b.slot));
        return rank != 0 ? rank : a.slot.compareTo(b.slot);
      });

    return SyncResult(
      current.copyWith(
        cards: cards,
        lastSync: now,
        clearFailing: true,
        issuerKeys: issuerKeys,
      ),
      signInRequired: response.signInRequired,
      rejected: rejected,
    );
  }

  Future<IssuedCredentialVerificationResult> _verify(
    IssuedCredential issued,
    List<Map<String, Object?>> issuerKeys,
    Map<String, Object?> holderJwk,
  ) =>
      IssuedCredentialVerifier(
        issuerJwtVerifier: IssuerJwtVerifier(
          clock: clock,
          allowedFutureSkew: receivedCredentialClockSkew,
        ),
      ).verify(
        compactSdJwt: issued.sdJwt,
        trustedIssuerKeys: issuerKeys,
        expectedIssuer: config.issuerId,
        holderPublicJwk: holderJwk,
      );

  Future<List<Map<String, Object?>>> _fetchKeys() async {
    try {
      final keys = await api.jwks();
      if (keys.isEmpty) {
        throw const SyncFailed(SyncProblem.server, 'empty JWKS');
      }
      return keys;
    } on NetworkException catch (e) {
      // Without keys nothing can be checked; the server sends the credentials
      // again next time, since they are not in `held`.
      throw SyncFailed(SyncProblem.offline, 'jwks: $e');
    } on ApiException catch (e) {
      throw SyncFailed(SyncProblem.offline, 'jwks: ${e.code}');
    }
  }
}

final credentialSyncProvider = Provider<CredentialSync>(
  (ref) => CredentialSync(
    config: ref.watch(appConfigProvider),
    api: ref.watch(issuerApiProvider),
    keys: ref.watch(holderKeyStoreProvider),
    clock: ref.watch(clockProvider),
  ),
);
