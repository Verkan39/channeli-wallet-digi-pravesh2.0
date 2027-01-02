import 'package:channeli_wallet/config/app_config.dart';
import 'package:flutter_test/flutter_test.dart';

AppConfig resolve({
  String? flavor = 'stage',
  String backendUrl = '',
  String issuerId = '',
  String audience = 'digipravesh://verifier',
  int qr = 30,
}) => AppConfig.resolve(
  flavorName: flavor,
  backendUrl: backendUrl,
  issuerId: issuerId,
  verifierAudience: audience,
  qrRefreshSeconds: qr,
);

void main() {
  group('AppConfig', () {
    test('stage defaults to the local backend', () {
      final c = resolve();
      expect(c.flavor, Flavor.stage);
      expect(c.backendUrl.toString(), 'http://localhost:8000');
      expect(c.issuerId, 'http://localhost:8000');
      expect(c.verifierAudience, 'digipravesh://verifier');
      expect(c.qrRefresh, const Duration(seconds: 30));
    });

    test('no flavour (flutter test, plain flutter run) means stage', () {
      expect(resolve(flavor: null).flavor, Flavor.stage);
    });

    test('issuer ID follows the backend URL unless set', () {
      expect(
        resolve(backendUrl: 'https://wallet.example.org/').issuerId,
        'https://wallet.example.org',
      );
      expect(
        resolve(
          backendUrl: 'https://wallet.example.org',
          issuerId: 'https://issuer.example.org',
        ).issuerId,
        'https://issuer.example.org',
      );
    });

    test('production needs an explicit HTTPS backend', () {
      expect(() => resolve(flavor: 'prod'), throwsA(isA<ConfigError>()));
      expect(
        () => resolve(flavor: 'prod', backendUrl: 'http://localhost:8000'),
        throwsA(isA<ConfigError>()),
      );
      expect(
        resolve(
          flavor: 'prod',
          backendUrl: 'https://wallet.example.org',
        ).flavor,
        Flavor.prod,
      );
    });

    test('stage allows plain HTTP only to this computer or the emulator', () {
      for (final ok in [
        'http://localhost:8000',
        'http://127.0.0.1:8000',
        'http://10.0.2.2:8000',
      ]) {
        expect(resolve(backendUrl: ok).backendUrl.toString(), ok);
      }
      expect(
        () => resolve(backendUrl: 'http://192.168.1.5:8000'),
        throwsA(isA<ConfigError>()),
      );
    });

    test('rejects malformed URLs, unknown flavours and bad intervals', () {
      expect(
        () => resolve(backendUrl: 'localhost'),
        throwsA(isA<ConfigError>()),
      );
      expect(
        () => resolve(backendUrl: 'https://x.org/?a=1'),
        throwsA(isA<ConfigError>()),
      );
      expect(() => resolve(flavor: 'dev'), throwsA(isA<ConfigError>()));
      expect(() => resolve(audience: ''), throwsA(isA<ConfigError>()));
      expect(() => resolve(qr: 31), throwsA(isA<ConfigError>()));
      expect(() => resolve(qr: 4), throwsA(isA<ConfigError>()));
    });

    test('redirect URI matches the backend default', () {
      expect(AppConfig.redirectUri, 'ciwallet://auth/callback');
    });
  });
}
