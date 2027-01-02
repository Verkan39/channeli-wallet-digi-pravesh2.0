import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'config/app_config.dart';
import 'routing/router.dart';
import 'theme/app_theme.dart';

class WalletApp extends ConsumerWidget {
  const WalletApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(appConfigProvider);
    return MaterialApp.router(
      title: 'Channel i Wallet',
      theme: buildAppTheme(),
      routerConfig: ref.watch(routerProvider),
      // A corner ribbon keeps stage builds from being mistaken for the real app.
      debugShowCheckedModeBanner: false,
      builder: (context, child) => config.isStage
          ? Banner(
              message: 'STAGE',
              location: BannerLocation.topEnd,
              color: const Color(0xFF8A5A00),
              child: child!,
            )
          : child!,
    );
  }
}
