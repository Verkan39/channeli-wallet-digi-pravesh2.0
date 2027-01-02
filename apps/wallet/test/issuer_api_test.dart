import 'dart:convert';
import 'dart:io';

import 'package:channeli_wallet/api/issuer_api.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

void main() {
  final base = Uri.parse('http://localhost:8000');
  late List<http.Request> requests;

  HttpIssuerApi api(Object Function(http.Request request) answer) {
    requests = [];
    return HttpIssuerApi(
      base,
      client: MockClient((request) async {
        requests.add(request);
        final result = answer(request);
        if (result is http.Response) return result;
        throw result;
      }),
    );
  }

  http.Response json(int status, Object body) => http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );

  test('exchanges the code with the verifier and redirect URI', () async {
    final client = api(
      (_) => json(200, {'access_token': 'ciw_s_x', 'subject': 'u1'}),
    );
    final token = await client.exchangeCode(
      code: 'ciw_c_1',
      codeVerifier: 'v' * 43,
      redirectUri: 'ciwallet://auth/callback',
    );
    expect(token.accessToken, 'ciw_s_x');
    final request = requests.single;
    expect(request.method, 'POST');
    expect(request.url.toString(), 'http://localhost:8000/api/auth/token');
    expect(request.headers['Authorization'], isNull);
    expect(jsonDecode(request.body), {
      'code': 'ciw_c_1',
      'code_verifier': 'v' * 43,
      'redirect_uri': 'ciwallet://auth/callback',
    });
  });

  test('sends the session as a bearer token', () async {
    final client = api((_) => json(200, {'nonce': 'abc', 'expires_in': 300}));
    expect(await client.challenge('ciw_s_1'), 'abc');
    expect(requests.single.headers['Authorization'], 'Bearer ciw_s_1');
  });

  test(
    'enrol: 201 is a new device, 200 a re-link; no chain is sent when absent',
    () async {
      final device = {
        'id': 7,
        'attestation': {
          'verified': true,
          'security_level': 'trusted_environment',
        },
      };
      var status = 201;
      final client = api((_) => json(status, device));

      final created = await client.enrol(
        't',
        proof: 'p',
        attestationChain: ['a', 'b'],
      );
      expect(created.created, isTrue);
      expect(created.attestationVerified, isTrue);
      expect(jsonDecode(requests.single.body), {
        'proof': 'p',
        'platform': 'android',
        'attestation_chain': ['a', 'b'],
      });

      status = 200;
      final relinked = await api((_) => json(status, device))
          .enrol('t', proof: 'p');
      expect(relinked.created, isFalse);
      expect(jsonDecode(requests.single.body), {
        'proof': 'p',
        'platform': 'android',
      });
    },
  );

  test('replace_existing is sent only when asked', () async {
    final client = api((_) => json(201, {'id': 8}));
    await client.enrol('t', proof: 'p', replaceExisting: true);
    expect(
      (jsonDecode(requests.single.body) as Map)['replace_existing'],
      isTrue,
    );
  });

  test('API errors keep their code and extra fields', () async {
    final client = api(
      (_) => json(409, {
        'error': 'device_change_too_soon',
        'detail': 'Wait.',
        'retry_after': '2027-01-03T09:30:00+00:00',
      }),
    );
    await expectLater(
      client.enrol('t', proof: 'p'),
      throwsA(
        isA<ApiException>()
            .having((e) => e.status, 'status', 409)
            .having((e) => e.code, 'code', 'device_change_too_soon')
            .having((e) => e.body['retry_after'], 'retry_after', isNotNull),
      ),
    );
  });

  test('401 session_ended carries the reason and time', () async {
    final client = api(
      (_) => json(401, {
        'error': 'session_ended',
        'reason': 'device_replaced',
        'ended_at': '2027-01-02T14:05:00+00:00',
        'detail': 'Moved.',
      }),
    );
    await expectLater(
      client.me('t'),
      throwsA(
        isA<SessionEndedException>()
            .having((e) => e.reason, 'reason', 'device_replaced')
            .having((e) => e.deviceGone, 'deviceGone', isTrue)
            .having(
              (e) => e.endedAt?.toUtc(),
              'endedAt',
              DateTime.utc(2027, 1, 2, 14, 5),
            ),
      ),
    );
  });

  test('a plain 401 means the token is unknown', () async {
    final client = api(
      (_) => json(401, {'detail': 'Invalid or expired session.'}),
    );
    await expectLater(
      client.me('t'),
      throwsA(
        isA<SessionEndedException>().having(
          (e) => e.reason,
          'reason',
          'invalid',
        ),
      ),
    );
  });

  test('no connection and non-JSON errors are told apart', () async {
    await expectLater(
      api((_) => const SocketException('down')).me('t'),
      throwsA(isA<NetworkException>()),
    );
    await expectLater(
      api((_) => http.Response('<html>Bad gateway</html>', 502)).me('t'),
      throwsA(isA<ApiException>().having((e) => e.code, 'code', 'http_502')),
    );
  });

  test('/api/me reads the name, other phone and sign_in_required', () async {
    final me = await api(
      (_) => json(200, {
        'subject': 'u1',
        'name': 'Aarav Sharma',
        'account': '24123001',
        'device': null,
        'other_device': {
          'id': 3,
          'platform': 'android',
          'registered_at': '2026-12-12T10:00:00Z',
        },
        'sign_in_required': true,
        'credentials': [],
      }),
    ).me('t');
    expect(me.name, 'Aarav Sharma');
    expect(me.account, '24123001');
    expect(me.deviceId, isNull);
    expect(me.otherDevice!.id, 3);
    expect(me.signInRequired, isTrue);
  });
}
