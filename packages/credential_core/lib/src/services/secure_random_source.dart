import 'dart:typed_data';

/// Supplies cryptographically secure random bytes to credential_core.
abstract interface class SecureRandomSource {
  /// Returns exactly [length] unpredictable bytes.
  ///
  /// Implementations must use a cryptographically secure random source and
  /// should reject non-positive lengths.
  Future<Uint8List> nextBytes(int length);
}
