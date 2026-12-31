import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('SdJwtDisclosureCodec', () {
    test('creates the documented SD-JWT encoding and SHA-256 digest', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );

      final result = await codec.create(
        credentialType: CredentialType.student,
        claimName: 'branch',
        claimValue: 'CSE',
      );

      expect(result.disclosure.salt, 'AAECAwQFBgcICQoLDA0ODw');
      expect(result.encoded,
          'WyJBQUVDQXdRRkJnY0lDUW9MREEwT0R3IiwiYnJhbmNoIiwiQ1NFIl0');
      expect(result.digest, 'DHaT_JNfmgQbPIPGNRTyDhf6cJhVoHWq2MNLp-rpU1E');
    });

    test('creates a separate salt for each claim', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );

      final disclosures = await codec.createAll(
        claims: const {'role': 'Student', 'branch': 'CSE'},
        credentialType: CredentialType.student,
      );

      expect(disclosures, hasLength(2));
      expect(disclosures[0].disclosure.salt,
          isNot(disclosures[1].disclosure.salt));
      expect(disclosures.map((item) => item.disclosure.claimName), [
        'role',
        'branch',
      ]);
    });

    test('rejects claim names outside the credential type schema', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );

      await expectLater(
        codec.create(
          credentialType: CredentialType.student,
          claimName: 'hostel_name',
          claimValue: 'Rajendra Bhawan',
        ),
        throwsArgumentError,
      );
    });

    test('rejects a claim value that breaks its value rule', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );

      await expectLater(
        codec.create(
          credentialType: CredentialType.student,
          claimName: 'current_year',
          claimValue: '3',
        ),
        throwsArgumentError,
      );
    });

    test('createAll rejects the whole set when any value is invalid', () async {
      final random = _CountingRandomSource();
      final codec = SdJwtDisclosureCodec(randomSource: random);

      await expectLater(
        codec.createAll(
          claims: const {'branch': 'CSE', 'current_year': 0},
          credentialType: CredentialType.student,
        ),
        throwsArgumentError,
      );
      expect(random.calls, 0);
    });

    test('rejects a random source that returns fewer than 128 bits', () async {
      final codec = SdJwtDisclosureCodec(randomSource: _ShortRandomSource());

      await expectLater(
        codec.create(
          credentialType: CredentialType.student,
          claimName: 'branch',
          claimValue: 'CSE',
        ),
        throwsStateError,
      );
    });

    test('parses the encoded disclosure and reproduces its digest', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );
      final encoded = await codec.create(
        credentialType: CredentialType.student,
        claimName: 'branch',
        claimValue: 'CSE',
      );

      final parsed = codec.parseAndDigest(encoded.encoded);

      expect(parsed.disclosure.salt, encoded.disclosure.salt);
      expect(parsed.disclosure.claimName, 'branch');
      expect(parsed.disclosure.claimValue, 'CSE');
      expect(parsed.digest, encoded.digest);
    });

    test('a changed encoded disclosure has a different digest', () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );
      final encoded = await codec.create(
        credentialType: CredentialType.student,
        claimName: 'branch',
        claimValue: 'CSE',
      );

      expect(codec.digestEncoded('${encoded.encoded}A'), isNot(encoded.digest));
    });

    test('changing the claim value or salt changes the expected digest',
        () async {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );
      final original = await codec.create(
        credentialType: CredentialType.student,
        claimName: 'branch',
        claimValue: 'CSE',
      );

      final changedClaim = codec.encode(
        Disclosure(
          salt: original.disclosure.salt,
          claimName: 'branch',
          claimValue: 'ECE',
        ),
      );
      final changedSalt = codec.encode(
        Disclosure(
          salt: 'different-salt',
          claimName: 'branch',
          claimValue: 'CSE',
        ),
      );

      expect(changedClaim.digest, isNot(original.digest));
      expect(changedSalt.digest, isNot(original.digest));
    });

    test('rejects malformed encoded disclosure data', () {
      final codec = SdJwtDisclosureCodec(
        randomSource: _SequenceRandomSource(),
      );

      expect(() => codec.parse('not*base64url'), throwsFormatException);
      expect(() => codec.parse('bnVsbA'), throwsFormatException);
    });
  });
}

class _SequenceRandomSource implements SecureRandomSource {
  var _sequence = 0;

  @override
  Future<Uint8List> nextBytes(int length) async {
    final start = _sequence++ * length;
    return Uint8List.fromList(
      List<int>.generate(length, (index) => (start + index) % 256),
    );
  }
}

class _CountingRandomSource implements SecureRandomSource {
  var calls = 0;

  @override
  Future<Uint8List> nextBytes(int length) async {
    calls++;
    return Uint8List(length);
  }
}

class _ShortRandomSource implements SecureRandomSource {
  @override
  Future<Uint8List> nextBytes(int length) async =>
      Uint8List.fromList(List<int>.filled(length - 1, 0));
}
