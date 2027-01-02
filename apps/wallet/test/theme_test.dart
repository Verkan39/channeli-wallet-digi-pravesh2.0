import 'dart:math' as math;

import 'package:channeli_wallet/theme/app_colors.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

/// WCAG 2.x contrast ratio between two opaque colours.
double contrast(Color a, Color b) {
  double lum(Color c) {
    double ch(double v) =>
        v <= 0.03928 ? v / 12.92 : math.pow((v + 0.055) / 1.055, 2.4) as double;
    return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
  }

  final (l1, l2) = (lum(a), lum(b));
  return (math.max(l1, l2) + 0.05) / (math.min(l1, l2) + 0.05);
}

void main() {
  // Every text colour on the background it is used on. AA needs 4.5:1.
  const pairs = {
    'white on primary (app bar, buttons)': (Colors.white, AppColors.primary),
    'primary on white (text buttons)': (AppColors.primary, AppColors.surface),
    'primary on tint (selected nav, banner title)': (
      AppColors.primary,
      AppColors.tint,
    ),
    'text on background': (AppColors.text, AppColors.background),
    'muted on white': (AppColors.textMuted, AppColors.surface),
    'muted on background': (AppColors.textMuted, AppColors.background),
    'valid chip': (AppColors.valid, AppColors.validBg),
    'expiring chip': (AppColors.expiring, AppColors.expiringBg),
    'expired/revoked chip': (AppColors.danger, AppColors.dangerBg),
  };

  for (final MapEntry(key: name, value: (fg, bg)) in pairs.entries) {
    test('$name passes WCAG AA', () {
      expect(contrast(fg, bg), greaterThanOrEqualTo(4.5));
    });
  }

  test('contrast helper matches known values', () {
    expect(contrast(Colors.black, Colors.white), closeTo(21, 0.01));
    expect(contrast(Colors.white, AppColors.primary), closeTo(7.1, 0.1));
  });
}
