import 'dart:typed_data';

import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  test(
      'creates disclosures and puts only selected claims in a presentation and SD-JWT',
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
    final compactSdJwt = SdJwt(
      issuerSignedJwt: 'sample.issuer.jwt',
      disclosures: selected,
    ).toCompactSerialization();
    final parsedSdJwt = SdJwt.parse(compactSdJwt);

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

    expect(
      parsedSdJwt.disclosures.map((item) => item.disclosure.claimName),
      ['role', 'branch'],
    );
    expect(
      parsedSdJwt.disclosures.map((item) => item.disclosure.claimName),
      isNot(contains('enrolment_number')),
    );
    expect(
      parsedSdJwt.disclosures
          .singleWhere((item) => item.disclosure.claimName == 'branch')
          .disclosure
          .claimValue,
      'CSE',
    );

    final sdJwtKbPresentation = Presentation.fromSelectedDisclosures(
      issuerSignedJwt: 'sample.issuer.jwt',
      selectedDisclosures: selected,
      keyBindingJwt: 'sample.holder.jwt',
    );
    final expectedCompact =
        'sample.issuer.jwt~${selected[0].encoded}~${selected[1].encoded}~'
        'sample.holder.jwt';

    expect(sdJwtKbPresentation.toCompactSerialization(), expectedCompact);
    expect(
      Presentation.fromJson(sdJwtKbPresentation.toJson())
          .toCompactSerialization(),
      expectedCompact,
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
