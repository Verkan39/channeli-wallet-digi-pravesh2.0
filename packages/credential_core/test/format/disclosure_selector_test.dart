import 'package:credential_core/credential_core.dart';
import 'package:test/test.dart';

void main() {
  group('DisclosureSelector', () {
    test('returns only approved disclosures in credential order', () {
      final held = [
        _heldDisclosure('role'),
        _heldDisclosure('branch'),
        _heldDisclosure('enrolment_number'),
      ];

      final selected = DisclosureSelector.select(
        heldDisclosures: held,
        approvedClaimNames: const {'branch', 'role'},
      );
      final presentation = Presentation(
        issuerSignedJwt: 'issuer.jwt.signature',
        disclosures: selected.map((item) => item.disclosure).toList(),
        keyBindingJwt: 'holder.jwt.signature',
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
            .singleWhere((item) => item.claimName == 'branch')
            .claimValue,
        'value-branch',
      );
    });

    test('rejects approved claims that are not held', () {
      expect(
        () => DisclosureSelector.select(
          heldDisclosures: [_heldDisclosure('role')],
          approvedClaimNames: const {'branch'},
        ),
        throwsArgumentError,
      );
    });

    test('rejects duplicate held disclosures for an approved claim', () {
      expect(
        () => DisclosureSelector.select(
          heldDisclosures: [
            _heldDisclosure('role'),
            _heldDisclosure('role'),
          ],
          approvedClaimNames: const {'role'},
        ),
        throwsArgumentError,
      );
    });
  });
}

EncodedDisclosure _heldDisclosure(String claimName) => EncodedDisclosure(
      disclosure: Disclosure(
        salt: 'salt-$claimName',
        claimName: claimName,
        claimValue: 'value-$claimName',
      ),
      encoded: 'encoded-$claimName',
      digest: 'digest-$claimName',
    );
