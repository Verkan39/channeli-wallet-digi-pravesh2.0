import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../keys/holder_key.dart';
import '../keys/key_encoding.dart';
import '../theme/app_colors.dart';
import '../widgets/common.dart';

/// Separate from the wallet's own key, so checking never touches it.
const keyCheckAlias = 'channeli_wallet_key_check';

/// Stage builds only: creates a key exactly like the wallet's, signs with the
/// real fingerprint / PIN prompt and verifies the signature.
class KeyCheckScreen extends ConsumerStatefulWidget {
  const KeyCheckScreen({super.key});

  @override
  ConsumerState<KeyCheckScreen> createState() => _KeyCheckScreenState();
}

class _KeyCheckScreenState extends ConsumerState<KeyCheckScreen> {
  DeviceKeySupport? _support;
  KeyDetails? _details;
  Map<String, Object?>? _jwk;
  int? _chainLength;
  String? _signResult;
  String? _error;
  bool _busy = false;

  HolderKeyStore get _store => ref.read(holderKeyStoreProvider);

  @override
  void initState() {
    super.initState();
    _run(() async {
      _support = await _store.support();
      if (await _store.hasKey(keyCheckAlias)) await _load();
    });
  }

  Future<void> _load() async {
    _details = await _store.details(keyCheckAlias);
    _jwk = await _store.publicJwk(keyCheckAlias);
    _chainLength = (await _store.attestationChain(keyCheckAlias)).length;
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
    } on HolderKeyException catch (e) {
      _error = '${e.error.message}\n(${e.error.name}: ${e.detail})';
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _create() => _run(() async {
    final random = Random.secure();
    final nonce = b64Url(List.generate(32, (_) => random.nextInt(256)));
    _signResult = null;
    await createWalletKey(
      _store,
      alias: keyCheckAlias,
      attestationChallenge: Uint8List.fromList(ascii.encode(nonce)),
    );
    await _load();
  });

  Future<void> _sign() => _run(() async {
    final signer =
        await DeviceHolderKeySigner.open(_store, alias: keyCheckAlias)
          ..prompt = const SignPrompt(
            title: 'Confirm it’s you',
            subtitle: 'Sign a test message',
          );
    final header = b64Url(utf8.encode('{"alg":"ES256","typ":"JWT"}'));
    final payload = b64Url(utf8.encode('{"check":"${DateTime.now()}"}'));
    final input = Uint8List.fromList(ascii.encode('$header.$payload'));
    final signature = await signer.sign(input);
    final ok = await const JoseEs256JwsVerifier().verify(
      signingInput: input,
      signature: signature,
      algorithm: 'ES256',
      publicKeyJwk: signer.publicKeyJwk,
    );
    _signResult = ok
        ? 'Signed and verified (${signature.length} bytes)'
        : 'Signed, but the signature did NOT verify';
  });

  Future<void> _delete() => _run(() async {
    await _store.deleteKey(keyCheckAlias);
    _details = null;
    _jwk = null;
    _chainLength = null;
    _signResult = null;
  });

  @override
  Widget build(BuildContext context) {
    final support = _support;
    final details = _details;
    final jwk = _jwk;
    String yesNo(bool v) => v ? 'Yes' : 'No';
    return Scaffold(
      appBar: AppBar(title: const Text('Key check')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const Text(
            'Creates a key exactly like the wallet’s (under a separate name), '
            'then signs with your fingerprint or PIN.',
          ),
          const SizedBox(height: 16),
          if (_signResult case final result?) ...[
            InfoBanner(title: 'Signature', body: result),
            const SizedBox(height: 16),
          ],
          if (_error case final error?) ...[
            WarningBanner(title: 'Problem', body: error),
            const SizedBox(height: 16),
          ],
          if (support != null) ...[
            const SectionLabel('This phone'),
            FieldGroup(
              children: [
                FieldRow('Screen lock set', yesNo(support.deviceSecure)),
                FieldRow(
                  'Fingerprint or PIN usable',
                  yesNo(support.canAuthenticate),
                ),
                FieldRow('StrongBox chip', yesNo(support.hasStrongBox)),
              ],
            ),
            const SizedBox(height: 16),
          ],
          if (details != null && jwk != null) ...[
            const SectionLabel('Key'),
            FieldGroup(
              children: [
                FieldRow('Kept in', details.securityLevel.label),
                FieldRow(
                  'Fingerprint or PIN per use',
                  yesNo(details.authPerUse),
                ),
                FieldRow(
                  'Lost when a fingerprint is added',
                  yesNo(details.invalidatedByNewBiometrics),
                ),
                FieldRow(
                  'x / y length',
                  '${(jwk['x']! as String).length} / '
                      '${(jwk['y']! as String).length} characters',
                ),
                FieldRow('Thumbprint', jwkThumbprint(jwk)),
                FieldRow('Attestation chain', '$_chainLength certificates'),
              ],
            ),
            const SizedBox(height: 16),
          ],
          if (_busy)
            const Padding(
              padding: EdgeInsets.all(16),
              child: Center(
                child: CircularProgressIndicator(color: AppColors.primary),
              ),
            ),
        ],
      ),
      bottomNavigationBar: BottomActions(
        children: [
          FilledButton(
            onPressed: _busy ? null : (details == null ? _create : _sign),
            child: Text(
              details == null ? 'Create key' : 'Sign with fingerprint',
            ),
          ),
          TextButton(
            onPressed: _busy || details == null ? null : _delete,
            child: const Text('Delete key'),
          ),
        ],
      ),
    );
  }
}
