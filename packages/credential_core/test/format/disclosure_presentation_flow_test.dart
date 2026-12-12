import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  test('creates disclosures and puts only selected claims in a presentation',
      () async {
    final codec = SdJwtDisclosureCodec(
      randomSource: _SequenceRandomSource(),
    );
    final heldDisclosures = await codec.createAll(
      claims: const {
        'role': 'Student',
        'branch': 'CSE',
        'enrolment_number': '2026CS001',
      },
      credentialType: CredentialType.student,
    );

    final selected = DisclosureSelector.select(
      heldDisclosures: heldDisclosures,
      approvedClaimNames: const {'role', 'branch'},
    );
    final presentation = Presentation(
      issuerSignedJwt: 'sample.issuer.jwt',
      disclosures: selected.map((item) => item.disclosure).toList(),
      keyBindingJwt: 'sample.holder.jwt',
    );
    final parsedPresentation = Presentation.fromJson(presentation.toJson());

    expect(
      parsedPresentation.disclosures.map((item) => item.claimName),
      ['role', 'branch'],
    );
    expect(
      parsedPresentation.disclosures.map((item) => item.claimName),
      isNot(contains('enrolment_number')),
    );
    expect(
      parsedPresentation.disclosures
          .singleWhere((item) => item.claimName == 'role')
          .claimValue,
      'Student',
    );
    expect(
      parsedPresentation.disclosures
          .singleWhere((item) => item.claimName == 'branch')
          .claimValue,
      'CSE',
    );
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
