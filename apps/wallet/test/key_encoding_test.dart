import 'dart:convert';
import 'dart:typed_data';

import 'package:channeli_wallet/keys/key_encoding.dart';
import 'package:credential_core/credential_core.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/p256.dart';

final _p = BigInt.parse(
  'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  radix: 16,
);
final _b = BigInt.parse(
  '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
  radix: 16,
);
final _n = BigInt.parse(
  'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  radix: 16,
);

/// The first point on P-256 with an x at or after [start] (stepping by
/// [step]); y = √(x³ − 3x + b), which works because p ≡ 3 (mod 4).
(Uint8List, Uint8List) pointNear(BigInt start, int step) {
  for (var x = start; ; x += BigInt.from(step)) {
    final rhs = (x * x * x - BigInt.from(3) * x + _b) % _p;
    final y = rhs.modPow((_p + BigInt.one) >> 2, _p);
    if ((y * y) % _p == rhs) {
      return (pad32(unsigned(x)), pad32(unsigned(y)));
    }
  }
}

Uint8List spkiOf(List<int> x, List<int> y) =>
    Uint8List.fromList([...spkiHeader, ...x, ...y]);

void main() {
  group('p256JwkFromSpki', () {
    test('x with leading zero bytes still gives 43 characters', () {
      final (x, y) = pointNear(BigInt.one, 1); // x is tiny: 31 zero bytes
      expect(x[0], 0);
      final jwk = p256JwkFromSpki(spkiOf(x, y));
      expect(jwk['x'], hasLength(43));
      expect(jwk['y'], hasLength(43));
      expect((jwk['x']! as String).startsWith('AAAA'), isTrue);
      expect(decodeB64Url(jwk['x']! as String), x);
      // credential_core's strict thumbprint accepts it.
      expect(jwkThumbprint(jwk), hasLength(43));
    });

    test('x with the top bit set is read as is, with no sign byte', () {
      final (x, y) = pointNear(_p - BigInt.from(100), -1);
      expect(x[0] & 0x80, isNonZero);
      final jwk = p256JwkFromSpki(spkiOf(x, y));
      expect(decodeB64Url(jwk['x']! as String), x);
      expect(decodeB64Url(jwk['y']! as String), y);
    });

    test('rejects the wrong length', () {
      final key = TestP256Key();
      expect(
        () => p256JwkFromSpki(key.spki.sublist(0, 90)),
        throwsA(isA<KeyEncodingException>()),
      );
      expect(
        () => p256JwkFromSpki(Uint8List.fromList([...key.spki, 0])),
        throwsA(isA<KeyEncodingException>()),
      );
    });

    test('rejects another curve or a compressed point', () {
      final spki = TestP256Key().spki;
      final otherCurve = Uint8List.fromList(spki)..[22] = 0x08;
      final compressed = Uint8List.fromList(spki)..[26] = 0x02;
      for (final bad in [otherCurve, compressed]) {
        expect(
          () => p256JwkFromSpki(bad),
          throwsA(isA<KeyEncodingException>()),
        );
      }
    });

    test('rejects a point that is not on the curve', () {
      final spki = TestP256Key().spki;
      spki[90] ^= 1;
      expect(() => p256JwkFromSpki(spki), throwsA(isA<KeyEncodingException>()));
    });
  });

  group('toFixed32Bytes', () {
    test('drops a Java sign byte', () {
      final value = [0x00, 0x80, ...List.filled(31, 7)];
      expect(toFixed32Bytes(value), [0x80, ...List.filled(31, 7)]);
    });

    test('left-pads a short value', () {
      expect(toFixed32Bytes(List.filled(31, 9)), [0, ...List.filled(31, 9)]);
      expect(toFixed32Bytes([5]), [...List.filled(31, 0), 5]);
    });

    test('keeps a 32-byte value', () {
      final value = List.generate(32, (i) => i + 1);
      expect(toFixed32Bytes(value), value);
    });

    test('rejects a value that really is longer than 32 bytes', () {
      expect(
        () => toFixed32Bytes([1, ...List.filled(32, 0)]),
        throwsA(isA<KeyEncodingException>()),
      );
    });
  });

  group('derSignatureToRaw', () {
    // 32 bytes with the top bit set (below n), so DER adds a sign byte.
    final big = BigInt.parse('c0${'11' * 31}', radix: 16);
    final small = BigInt.parse('2b' * 31, radix: 16); // 31 bytes

    test('R of 33 bytes (sign byte) and S of 31 bytes', () {
      final der = derSignature(big, small);
      expect(der[3], 33); // R's DER length
      expect(der[3 + 33 + 2], 31); // S's DER length
      final raw = derSignatureToRaw(der);
      expect(raw, hasLength(64));
      expect(toBigInt(raw.sublist(0, 32)), big);
      expect(toBigInt(raw.sublist(32)), small);
      expect(raw[32], 0);
    });

    test('R of 31 bytes and S of 33 bytes', () {
      final raw = derSignatureToRaw(derSignature(small, big));
      expect(toBigInt(raw.sublist(0, 32)), small);
      expect(toBigInt(raw.sublist(32)), big);
    });

    test('very small values', () {
      final raw = derSignatureToRaw(derSignature(BigInt.one, BigInt.two));
      expect(raw, [...List.filled(31, 0), 1, ...List.filled(31, 0), 2]);
    });

    test('rejects malformed DER', () {
      final good = derSignature(big, small);
      final cases = <String, List<int>>{
        'trailing byte': [...good, 0],
        'wrong outer tag': [0x31, ...good.skip(1)],
        'outer length too long': [0x30, good[1] + 1, ...good.skip(2)],
        'negative R': derRaw([0x80, 1], [1]),
        'non-minimal R': derRaw([0x00, 0x01], [1]),
        'zero R': derRaw([0x00], [1]),
        'R equal to n': derRaw([0, ...unsigned(_n)], [1]),
        'third integer': [
          0x30, 9, 0x02, 1, 1, 0x02, 1, 1, 0x02, 1, 1, //
        ],
        'indefinite length': [0x30, 0x80, 0x02, 1, 1, 0x02, 1, 1, 0, 0],
        'empty': [],
      };
      cases.forEach((name, bytes) {
        expect(
          () => derSignatureToRaw(Uint8List.fromList(bytes)),
          throwsA(isA<KeyEncodingException>()),
          reason: name,
        );
      });
    });
  });

  test('real keys and signatures round-trip and verify', () async {
    const verifier = JoseEs256JwsVerifier();
    final header = b64Url(utf8.encode('{"alg":"ES256"}'));
    for (var i = 0; i < 40; i++) {
      final key = TestP256Key();
      final jwk = p256JwkFromSpki(key.spki);
      expect(jwk['x'], hasLength(43));
      expect(jwk['y'], hasLength(43));
      final input = ascii.encode('$header.${b64Url(utf8.encode('m$i'))}');
      final raw = derSignatureToRaw(key.signDer(input));
      expect(
        await verifier.verify(
          signingInput: Uint8List.fromList(input),
          signature: raw,
          algorithm: 'ES256',
          publicKeyJwk: jwk,
        ),
        isTrue,
      );
    }
  });
}

/// DER signature from explicit (possibly invalid) integer contents.
List<int> derRaw(List<int> r, List<int> s) {
  final body = [0x02, r.length, ...r, 0x02, s.length, ...s];
  return [0x30, body.length, ...body];
}
