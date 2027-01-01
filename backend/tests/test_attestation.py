import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from issuer.devices import der
from issuer.devices.attestation import pinned_root_keys, verify_android_attestation
from issuer.devices.revocation import (
    refresh_revocation_list,
    revoked_serials,
    store_revocation_list,
)
from issuer.jose import public_jwk

from .attestation_fixtures import (
    ChainOptions,
    build_chain,
    with_facts,
)

CHALLENGE = b"enrolment-nonce-from-the-server"


@pytest.fixture
def device_key():
    return ec.generate_private_key(ec.SECP256R1())


def verify(root, device_key, options=None, *, challenge=CHALLENGE, chain=None):
    if chain is None:
        chain, _ = build_chain(root, device_key, CHALLENGE, options)
    return verify_android_attestation(
        chain,
        challenge=challenge,
        enrolled_jwk=public_jwk(device_key.public_key()),
        now=datetime.now(UTC),
    )


class TestGenuineAttestation:
    def test_tee_key_from_the_wallet_meets_the_hardware_requirement(
        self, attestation_root, device_key
    ):
        result = verify(attestation_root, device_key)

        assert result.verified
        assert result.problems == ()
        assert result.security_level == "trusted_environment"
        assert result.origin_generated is True
        assert result.app_verified is True
        assert result.user_auth_per_use is True
        assert result.verified_boot is True and result.device_locked is True
        assert result.meets_hardware_requirement

    def test_strongbox_is_recognised(self, attestation_root, device_key):
        result = verify(attestation_root, device_key, with_facts(security_level=2))
        assert result.security_level == "strongbox"
        assert result.meets_hardware_requirement

    def test_unknown_new_tags_are_skipped(self, attestation_root, device_key):
        options = with_facts(
            extra_hardware_tags={724: der_integer(5), 999: der_integer(1)}
        )
        assert verify(attestation_root, device_key, options).meets_hardware_requirement


def der_integer(value: int) -> bytes:
    from pyasn1.codec.der import encoder
    from pyasn1.type import univ

    return encoder.encode(univ.Integer(value))


class TestUntrustworthyChains:
    """Each of these makes the attestation itself unverified."""

    @pytest.mark.parametrize(
        ("options", "problem"),
        [
            (ChainOptions(sign_leaf_with_wrong_key=True), "chain_signature_invalid"),
            (ChainOptions(intermediate_expired=True), "certificate_expired"),
            (ChainOptions(include_extension=False), "extension_missing"),
            (ChainOptions(raw_extension=b"\x30\x80\x00\x00"), "extension_unparseable"),
            (with_facts(curve=2), "unexpected_key_parameters"),
            (with_facts(algorithm=1), "unexpected_key_parameters"),
            (with_facts(purposes=(0,)), "unexpected_key_parameters"),
        ],
    )
    def test_reported_problem(self, attestation_root, device_key, options, problem):
        result = verify(attestation_root, device_key, options)
        assert not result.verified
        assert problem in result.problems
        assert not result.meets_hardware_requirement

    def test_wrong_challenge(self, attestation_root, device_key):
        result = verify(attestation_root, device_key, challenge=b"a different nonce")
        assert "challenge_mismatch" in result.problems and not result.verified

    def test_leaf_for_a_different_key(self, attestation_root, device_key):
        other = ec.generate_private_key(ec.SECP256R1()).public_key()
        result = verify(
            attestation_root, device_key, ChainOptions(leaf_public_key=other)
        )
        assert "key_mismatch" in result.problems and not result.verified

    def test_root_not_pinned(self, attestation_root, device_key, settings, tmp_path):
        from .attestation_fixtures import FakeAttestationRoot

        other_root = FakeAttestationRoot()
        chain, _ = build_chain(other_root, device_key, CHALLENGE)
        result = verify(attestation_root, device_key, chain=chain)
        assert "untrusted_root" in result.problems and not result.verified

    def test_revoked_certificate(self, attestation_root, device_key):
        chain, certificates = build_chain(attestation_root, device_key, CHALLENGE)
        store_revocation_list(
            {f"{certificates[1].serial_number:x}": {"status": "REVOKED"}}
        )
        result = verify(attestation_root, device_key, chain=chain)
        assert "certificate_revoked" in result.problems and not result.verified

    @pytest.mark.parametrize(
        "chain",
        [["not base64!", "AAAA"], ["QUJD"], []],
        ids=["bad-base64", "single-cert", "empty"],
    )
    def test_malformed_chains(self, attestation_root, device_key, chain):
        result = verify(attestation_root, device_key, chain=chain)
        assert not result.verified
        assert result.problems[0] in {"chain_unparseable", "no_attestation_chain"}


class TestRecordedWeaknesses:
    """Genuine attestations of weaker keys: verified, but not hardware-grade."""

    @pytest.mark.parametrize(
        ("options", "problem", "attribute", "value"),
        [
            (
                with_facts(security_level=0, all_software_enforced=True),
                "software_only",
                "security_level",
                "software",
            ),
            (
                with_facts(origin=2),
                "not_generated_in_keystore",
                "origin_generated",
                False,
            ),
            (
                with_facts(auth_timeout=300),
                "auth_not_per_use",
                "user_auth_per_use",
                False,
            ),
            (
                with_facts(user_auth_type=None, no_auth_required=True),
                "auth_not_per_use",
                "user_auth_per_use",
                False,
            ),
            (
                with_facts(verified_boot_state=2),
                "boot_not_verified",
                "verified_boot",
                False,
            ),
            (
                with_facts(device_locked=False),
                "bootloader_unlocked",
                "device_locked",
                False,
            ),
            (
                with_facts(packages=("com.evil.copy",)),
                "app_mismatch",
                "app_verified",
                False,
            ),
            (
                with_facts(signature_digests=("00" * 32,)),
                "app_mismatch",
                "app_verified",
                False,
            ),
        ],
    )
    def test_weakness_is_recorded(
        self, attestation_root, device_key, options, problem, attribute, value
    ):
        result = verify(attestation_root, device_key, options)
        assert result.verified
        assert problem in result.problems
        assert getattr(result, attribute) == value
        assert not result.meets_hardware_requirement

    def test_app_check_not_configured(self, attestation_root, device_key, settings):
        settings.WALLET_ANDROID_CERT_DIGESTS = []
        result = verify(attestation_root, device_key)
        assert result.app_verified is None
        assert "app_check_not_configured" in result.problems
        assert result.verified and not result.meets_hardware_requirement

    def test_unknown_revocation_status(self, attestation_root, device_key):
        from django.core.cache import cache

        cache.clear()
        result = verify(attestation_root, device_key)
        assert "revocation_status_unknown" in result.problems
        assert result.verified and not result.meets_hardware_requirement


class TestRevocationList:
    def test_stale_list_counts_as_unknown(self, settings):
        settings.ATTESTATION_STATUS_MAX_AGE_HOURS = 48
        now = datetime.now(UTC)
        store_revocation_list({"abc": {}}, fetched_at=now - timedelta(hours=49))
        assert revoked_serials(now) is None
        store_revocation_list({"ABC": {}}, fetched_at=now)
        assert revoked_serials(now) == {"abc"}

    def test_refresh_downloads_and_caches(self, monkeypatch):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, *args):
                return json.dumps({"entries": {"1f": {"status": "REVOKED"}}}).encode()

        monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Response())
        assert refresh_revocation_list() == 1
        assert revoked_serials(datetime.now(UTC)) == {"1f"}


class TestPinnedRoots:
    def test_published_google_roots_load(self, settings):
        keys = pinned_root_keys(str(settings.ATTESTATION_ROOTS_FILE))
        assert len(keys) == 2  # RSA hardware root and ECDSA Key Attestation CA1


class TestDerReader:
    @pytest.mark.parametrize(
        "data",
        [
            b"\x30\x80\x00\x00",  # indefinite length
            b"\x04\x81\x01\x00",  # non-minimal long-form length
            b"\x04\x02\x00",  # value runs past the end
            b"\x04\x01\x00\x00",  # trailing bytes
            b"\xbf\x1e\x00",  # non-minimal high tag number
        ],
    )
    def test_rejects_non_der(self, data):
        with pytest.raises(der.DerError):
            der.parse_single(data)

    def test_rejects_non_minimal_integers_and_bad_booleans(self):
        with pytest.raises(der.DerError):
            der.as_int(der.parse_single(b"\x02\x02\x00\x01"))
        with pytest.raises(der.DerError):
            der.as_bool(der.parse_single(b"\x01\x01\x01"))

    def test_reads_high_tag_numbers(self):
        tlv = der.parse_single(b"\xbf\x85\x40\x03\x02\x01\x05")
        assert (tlv.tag_class, tlv.constructed, tlv.number) == (2, True, 704)
        assert der.as_int(der.parse_single(tlv.value)) == 5
