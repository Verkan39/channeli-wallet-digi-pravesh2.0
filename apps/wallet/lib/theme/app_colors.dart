import 'package:material_ui/material_ui.dart';

/// Colours from the "Wallet wireframes v2" Figma page. Text colours are
/// checked against their backgrounds in `test/theme_test.dart` (WCAG AA).
abstract final class AppColors {
  /// Channel i purple, sampled from channeli.in. 7.1:1 on white.
  static const primary = Color(0xFF6438C8);

  /// Selected rows, navigation indicator, info banners.
  static const tint = Color(0xFFF0EBFB);

  /// Launcher icon tile.
  static const iconTile = Color(0xFFF3EFFC);

  static const background = Color(0xFFF4F6F8);
  static const surface = Color(0xFFFFFFFF);
  static const border = Color(0xFFD5DAE0);
  static const text = Color(0xFF1B1C1D);
  static const textMuted = Color(0xFF5A5F66);

  // Credential status chips: text on its own light background.
  static const valid = Color(0xFF1E7B34);
  static const validBg = Color(0xFFE6F4EA);
  static const expiring = Color(0xFF8A5A00);
  static const expiringBg = Color(0xFFFDF3E1);
  static const danger = Color(0xFFB3261E);
  static const dangerBg = Color(0xFFFBE9E7);
}
