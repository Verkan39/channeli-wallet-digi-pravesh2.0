/// How the wallet shows a credential card: the four states the assignment
/// lists for Wallet Home.
enum CredentialDisplayStatus { valid, expiringSoon, expired, revoked }

/// Works out a card's state. Revocation wins over everything; a credential is
/// "expiring soon" within [expiringSoonWithin] of its expiry, the window in
/// which the issuer renews it on the next sync.
CredentialDisplayStatus credentialDisplayStatus({
  required DateTime expiresAt,
  required DateTime now,
  bool revoked = false,
  Duration expiringSoonWithin = const Duration(days: 7),
}) {
  if (revoked) return CredentialDisplayStatus.revoked;
  if (!expiresAt.isAfter(now)) return CredentialDisplayStatus.expired;
  if (expiresAt.difference(now) <= expiringSoonWithin) {
    return CredentialDisplayStatus.expiringSoon;
  }
  return CredentialDisplayStatus.valid;
}
