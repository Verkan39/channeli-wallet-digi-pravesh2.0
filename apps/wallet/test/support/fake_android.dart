import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'p256.dart';

const _channel = MethodChannel('channeli_wallet/holder_key');

/// Stands in for HolderKeyChannel.kt: answers like the Android Keystore
/// (X.509 public key, DER signatures) using a real `jose` key.
class FakeAndroid {
  FakeAndroid() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, _handle);
  }

  TestP256Key key = TestP256Key();
  Map<String, Object?> details = {
    'securityLevel': 'trusted_environment',
    'userAuthRequired': true,
    'authTimeoutSeconds': 0,
    'invalidatedByNewBiometrics': false,
  };
  bool deviceSecure = true;
  bool hasKey = false;
  String? failWith;
  Uint8List? spkiOverride;
  final calls = <MethodCall>[];

  /// Like the Keystore: a new key each time, replacing any old one.
  Map<String, Object?> _create() {
    key = TestP256Key();
    hasKey = true;
    return details;
  }

  Object? _delete() {
    hasKey = false;
    return null;
  }

  int count(String method) => calls.where((c) => c.method == method).length;

  Future<Object?> _handle(MethodCall call) async {
    calls.add(call);
    if (failWith != null) {
      throw PlatformException(code: failWith!, message: 'from Android');
    }
    final args = (call.arguments as Map?) ?? {};
    return switch (call.method) {
      'status' => {
        'deviceSecure': deviceSecure,
        'canAuthenticate': true,
        'hasStrongBox': false,
      },
      'createKey' => _create(),
      'details' => details,
      'hasKey' => hasKey,
      'publicKey' => spkiOverride ?? key.spki,
      'attestationChain' => [Uint8List(8), Uint8List(8), Uint8List(8)],
      'sign' => key.signDer(args['data'] as Uint8List),
      'deleteKey' => _delete(),
      _ => throw MissingPluginException(),
    };
  }
}
