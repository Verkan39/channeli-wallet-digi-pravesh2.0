import 'package:channeli_wallet/auth/sign_in.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('flutter_web_auth_2');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test(
    'sign-in opens a private tab, so Chrome’s Channel i login is unused',
    () async {
      Map<Object?, Object?>? options;
      messenger.setMockMethodCallHandler(channel, (call) async {
        options = (call.arguments as Map)['options'] as Map<Object?, Object?>;
        return 'ciwallet://auth/callback?code=c&state=s';
      });

      final result = await const CustomTabsBrowserAuth().authenticate(
        Uri.parse('http://localhost:8000/auth/wallet/start'),
        callbackScheme: 'ciwallet',
      );

      expect(result.scheme, 'ciwallet');
      expect(options!['preferEphemeral'], isTrue);
    },
  );

  test('a cancelled tab is reported as cancelled', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      throw PlatformException(code: 'CANCELED');
    });
    await expectLater(
      const CustomTabsBrowserAuth().authenticate(
        Uri.parse('http://localhost:8000/auth/wallet/start'),
        callbackScheme: 'ciwallet',
      ),
      throwsA(
        isA<SignInException>().having(
          (e) => e.problem,
          'problem',
          SignInProblem.cancelled,
        ),
      ),
    );
  });
}
