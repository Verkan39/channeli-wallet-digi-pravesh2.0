/// Every path in the app, so screens never hard-code strings.
abstract final class Routes {
  /// Blank while the stored session is read at launch.
  static const start = '/';
  static const signIn = '/sign-in';
  static const setUp = '/set-up';
  static const moved = '/moved';

  // Bottom navigation tabs.
  static const wallet = '/wallet';
  static const history = '/history';
  static const profile = '/profile';

  /// [id] is the card's slot; Faculty/Staff slots contain a colon.
  static String credential(String id) =>
      '/wallet/credential/${Uri.encodeComponent(id)}';

  /// Screen 8 preview in stage builds; W4 derives this state from sync.
  static const walletCantRenew = '/wallet?state=cant-renew';

  static const share = '/share';
  static const shareCustom = '/share/custom';
  static const shareConfirm = '/share/confirm';
  static const shareQr = '/share/qr';

  /// Stage builds only.
  static const devScreens = '/dev/screens';
  static const devKeyCheck = '/dev/key-check';
}
